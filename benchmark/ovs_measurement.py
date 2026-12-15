"""Benign probes and DROP confirmation using switch counters."""
from concurrent.futures import ThreadPoolExecutor
import json
import re
import subprocess
import time

from topology_spec import PATHS, ip, label, switch

POLL_S = 0.025
CONTROL_PAIR = (5, 6)
HARD_TIMEOUT_S = 8


def wait_file(path, seconds):
    until = time.monotonic() + seconds
    while not path.is_file():
        if time.monotonic() >= until:
            raise TimeoutError(f"Missing signal: {path.name}")
        time.sleep(.03)
    return json.loads(path.read_text())


def read_drop(prefix, dpid, pair):
    start = time.time_ns()
    text = subprocess.check_output(
        ["ovs-ofctl", "-O", "OpenFlow10", "dump-flows", f"{prefix}s{dpid}"],
        text=True, timeout=3,
    )
    end = time.time_ns()
    src, dst = map(ip, pair)
    matches = []
    for line in text.splitlines():
        if not line.rstrip().endswith("actions=drop"):
            continue
        fields = dict(re.findall(r"\b(nw_src|nw_dst|n_packets|hard_timeout)=([0-9.]+)(?=[ ,])", line))
        if (fields.get("nw_src"), fields.get("nw_dst")) != (src, dst):
            continue
        if fields.get("hard_timeout") != str(HARD_TIMEOUT_S):
            raise RuntimeError(f"DROP has an unexpected timeout on s{dpid}")
        matches.append({"line": line.strip(), "packets": int(fields["n_packets"])})
    if len(matches) > 1:
        raise RuntimeError(f"Multiple exact rules on s{dpid}")
    return {"dpid": dpid, "start_ns": start, "end_ns": end,
            "rule": matches[0] if matches else None}


def monitor_case(root, index, pair, hosts, prefix, probe, rules, save, pool):
    armed = root / f"start-probe-{index:02d}.json"
    request = wait_file(armed, 65)
    if tuple(request["hosts"]) != pair or pair not in PATHS or pair == CONTROL_PAIR:
        raise RuntimeError("Probe pair does not match the isolated test plan")
    if any(rules().values()) or not probe(hosts[pair[0]], ip(pair[1]))["ok"]:
        raise RuntimeError(f"Baseline is unreachable or already blocked for {label(pair)}")
    sender = hosts[pair[0]].popen(
        ["ping", "-n", "-q", "-i", "0.05", "-w", "32", ip(pair[1])],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    try:
        save(f"probe-ready-{index:02d}.json", {"hosts": pair, "interval_ms": 50})
        edges = sorted(set(map(switch, pair)))
        last_zero = {}
        first_positive = None
        saw_rule = False
        finish = root / f"actuation-{index:02d}.json"
        limit = time.monotonic() + 27
        while time.monotonic() < limit:
            snapshots = list(pool.map(lambda dpid: read_drop(prefix, dpid, pair), edges))
            if any(item["rule"] for item in snapshots):
                saw_rule = True
            positive = [item for item in snapshots if item["rule"] and item["rule"]["packets"] > 0]
            if positive and first_positive is None:
                first_positive = min(positive, key=lambda item: item["end_ns"])
                first_positive["prior_poll_start_ns"] = min(last_zero.values(), default=None)
            for item in snapshots:
                if not item["rule"] or item["rule"]["packets"] == 0:
                    last_zero[item["dpid"]] = item["start_ns"]
            if finish.exists():
                intent = json.loads(finish.read_text())
                if intent["sent"]:
                    if first_positive is not None and all(item["rule"] for item in snapshots):
                        installed = rules()
                        wanted = {f"{prefix}s{edge}" for edge in edges}
                        if {name for name, rows in installed.items() if rows} != wanted:
                            raise RuntimeError("DROP appeared outside the expected edge switches")
                        if not probe(hosts[CONTROL_PAIR[0]], ip(CONTROL_PAIR[1]))["ok"]:
                            raise RuntimeError("The control flow was affected")
                        if probe(hosts[pair[0]], ip(pair[1]))["ok"]:
                            raise RuntimeError("The target flow responded while it should have been blocked")
                        break
                else:
                    if saw_rule or first_positive or any(rules().values()):
                        raise RuntimeError("A DROP occurred after actuation was denied")
                    if not probe(hosts[pair[0]], ip(pair[1]))["ok"]:
                        raise RuntimeError("The negative-control flow became unreachable")
                    save(f"measurement-{index:02d}.json", {"hosts": pair, "drop": False,
                                                     "remained_reachable": True})
                    return
            if sender.poll() is not None:
                raise RuntimeError("The continuous probe stopped before confirmation")
            time.sleep(POLL_S)
        else:
            raise TimeoutError(f"OVS did not confirm a DROP for {label(pair)}")
        recovery_due = time.monotonic() + HARD_TIMEOUT_S + 3
        while time.monotonic() < recovery_due:
            if not any(rules().values()) and probe(hosts[pair[0]], ip(pair[1]))["ok"]:
                save(f"measurement-{index:02d}.json", {
                    "hosts": pair, "drop": True, "first_positive": first_positive,
                    "edges": edges, "rules": installed, "hard_timeout_s": HARD_TIMEOUT_S,
                    "recovered_ns": time.time_ns(), "control_accessible": True,
                })
                print(f"[OVS] {label(pair)} | DROP confirmed on s{first_positive['dpid']} "
                      f"| edge switches={edges} | recovery confirmed", flush=True)
                return
            time.sleep(.12)
        raise RuntimeError(f"DROP did not expire with traffic recovery for {label(pair)}")
    finally:
        if sender.poll() is None:
            sender.terminate()
            sender.wait(timeout=4)


def monitor_live(root, planned, hosts, prefix, probe, rules, save):
    if not probe(hosts[CONTROL_PAIR[0]], ip(CONTROL_PAIR[1]))["ok"]:
        raise RuntimeError("The independent control pair is unreachable")
    with ThreadPoolExecutor(max_workers=2) as pool:
        for index, pair in enumerate(planned, 1):
            monitor_case(root, index, tuple(pair), hosts, prefix, probe, rules, save, pool)
