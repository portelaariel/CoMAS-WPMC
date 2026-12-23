"""Isolated Mininet topology for live-traffic DDoS scenarios (iperf3 vs hping3)."""
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

from mininet.link import Link
from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController

from ovs_measurement import CONTROL_PAIR, HARD_TIMEOUT_S, POLL_S, read_drop, wait_file
from topology_spec import DOMAINS, HOSTS, LINKS, SWITCHES as DPIDS, ip, label, switch, switch_domain

ROOT = Path(sys.argv[1])
PLAN = json.loads((ROOT / "plan.json").read_text())
PREFIX = PLAN["prefix"]
OWNER = int(os.environ.get("SUDO_UID", os.getuid())), int(os.environ.get("SUDO_GID", os.getgid()))
SWITCHES = [f"{PREFIX}s{i}" for i in DPIDS]


def save(name, value):
    tmp = ROOT / (name + ".tmp")
    tmp.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n")
    os.chown(tmp, *OWNER)
    tmp.rename(ROOT / name)


def probe(host, address):
    result = host.popen(
        ["ping", "-c", "1", "-W", "1", address],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    output, _ = result.communicate(timeout=5)
    return {"ok": result.returncode == 0, "output": output}


def scoped_drop_rules(ip_pairs):
    found = {}
    for sw in SWITCHES:
        result = subprocess.check_output(
            ["ovs-ofctl", "-O", "OpenFlow10", "dump-flows", sw],
            text=True, timeout=5,
        )
        matches = []
        for line in result.splitlines():
            if not line.rstrip().endswith("actions=drop"):
                continue
            fields = dict(re.findall(r"\b(nw_src|nw_dst)=([0-9.]+)(?=[ ,])", line))
            if (fields.get("nw_src"), fields.get("nw_dst")) in ip_pairs:
                matches.append(line.strip())
        found[sw] = matches
    return found


def stop_proc(proc):
    if proc is not None and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2)


def run_baseline_iperf(source, dest, duration_s, rate="1M"):
    server = dest.popen(
        ["iperf3", "-s", "-1", "-B", dest.IP()],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
    )
    client = None
    try:
        time.sleep(0.4)
        client = source.popen(
            ["iperf3", "-c", dest.IP(), "-b", rate, "-t", str(duration_s), "-J"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        out, err = client.communicate(timeout=duration_s + 15)
        if client.returncode:
            raise RuntimeError(f"Baseline iperf3 failed: {err or out}")
        report = json.loads(out)
        return report["end"]["sum_received"]["bytes"]
    finally:
        stop_proc(client)
        stop_proc(server)


def start_attack(source, dest, scenario):
    gen = scenario["generator"]
    params = scenario.get("params", {})
    attack_s = int(scenario.get("attack_s", 30))
    procs = []
    if gen == "iperf_tcp":
        rate = str(params.get("rate", "40M"))
        server = dest.popen(
            ["iperf3", "-s", "-1", "-B", dest.IP()],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        time.sleep(0.3)
        client = source.popen(
            ["iperf3", "-c", dest.IP(), "-b", rate, "-t", str(attack_s)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        procs.extend([client, server])
    elif gen == "hping_syn":
        interval_us = int(params.get("interval_us", 200))
        payload = int(params.get("payload_bytes", 120))
        port = int(params.get("port", 80))
        cmd = ["hping3", "-S", "-p", str(port), "-i", f"u{interval_us}", "-d", str(payload), dest.IP()]
        procs.append(source.popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    elif gen == "hping_icmp":
        interval_us = int(params.get("interval_us", 200))
        payload = int(params.get("payload_bytes", 120))
        cmd = ["hping3", "--icmp", "-i", f"u{interval_us}", "-d", str(payload), dest.IP()]
        procs.append(source.popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    else:
        raise ValueError(f"Unknown attack generator: {gen}")
    return procs


def execute_scenario(hosts, scenario):
    sid = scenario["id"]
    pair = tuple(scenario["hosts"])
    ip_pairs = {tuple(map(ip, pair))}
    source, dest = hosts[pair[0]], hosts[pair[1]]
    edges = sorted(set(map(switch, pair)))

    wait_file(ROOT / f"start-scenario-{sid}.json", 120)
    if any(scoped_drop_rules(ip_pairs).values()):
        raise RuntimeError(f"Residual DROP before scenario {sid}")
    if not probe(source, ip(pair[1]))["ok"]:
        raise RuntimeError(f"Target pair unreachable before scenario {sid}")
    if not probe(hosts[CONTROL_PAIR[0]], ip(CONTROL_PAIR[1]))["ok"]:
        raise RuntimeError(f"Control pair unreachable before scenario {sid}")

    baseline_s = int(scenario.get("baseline_s", 12))
    baseline_bytes = run_baseline_iperf(source, dest, baseline_s, rate="1M")
    print(f"[BASELINE] {sid} | {label(pair)} | {baseline_bytes} bytes over {baseline_s}s", flush=True)
    save(f"baseline-ready-{sid}.json", {"id": sid, "hosts": list(pair), "baseline_bytes": baseline_bytes})

    attack_procs = start_attack(source, dest, scenario)
    ping_probe = source.popen(
        ["ping", "-n", "-q", "-i", "0.1", "-w", "45", dest.IP()],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    attack_started_ns = time.time_ns()
    save(f"attack-started-{sid}.json", {
        "id": sid, "hosts": list(pair), "generator": scenario["generator"],
        "started_ns": attack_started_ns,
    })
    print(f"[ATTACK] {sid} ({scenario['generator']}) started on {label(pair)}", flush=True)

    finish = ROOT / f"actuation-{sid}.json"
    first_positive = None
    saw_rule = False
    last_zero = {}
    try:
        limit = time.monotonic() + int(scenario.get("attack_s", 35)) + 15
        while time.monotonic() < limit:
            snapshots = [read_drop(PREFIX, dpid, pair) for dpid in edges]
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
                        installed = scoped_drop_rules(ip_pairs)
                        ctrl_ok = probe(hosts[CONTROL_PAIR[0]], ip(CONTROL_PAIR[1]))["ok"]
                        blocked_ok = not probe(source, ip(pair[1]))["ok"]
                        break
                else:
                    for p in attack_procs:
                        stop_proc(p)
                    stop_proc(ping_probe)
                    time.sleep(0.3)
                    reachable = probe(source, ip(pair[1]))["ok"]
                    save(f"measurement-{sid}.json", {
                        "id": sid, "hosts": list(pair), "drop": False,
                        "saw_rule": saw_rule, "remained_reachable": reachable,
                    })
                    return
            time.sleep(POLL_S)
        else:
            raise TimeoutError(f"OVS did not confirm DROP for {sid}")
    finally:
        for p in attack_procs:
            stop_proc(p)
        stop_proc(ping_probe)

    recovery_due = time.monotonic() + HARD_TIMEOUT_S + 5
    while time.monotonic() < recovery_due:
        if not any(scoped_drop_rules(ip_pairs).values()) and probe(source, ip(pair[1]))["ok"]:
            save(f"measurement-{sid}.json", {
                "id": sid, "hosts": list(pair), "drop": True,
                "attack_started_ns": attack_started_ns,
                "first_positive": first_positive,
                "edges": edges, "rules": installed,
                "hard_timeout_s": HARD_TIMEOUT_S,
                "control_accessible": ctrl_ok,
                "blocked_during_drop": blocked_ok,
                "recovered_ns": time.time_ns(),
            })
            print(f"[OVS] {sid} | DROP confirmed on s{first_positive['dpid']} | recovery OK | ctrl={ctrl_ok}", flush=True)
            return
        time.sleep(0.15)
    raise RuntimeError(f"DROP did not recover for {sid}")


def interrupt(_sig, _frame):
    raise KeyboardInterrupt("Live topology interrupted")


def run():
    setLogLevel("warning")
    signal.signal(signal.SIGHUP, interrupt)
    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGINT, interrupt)

    existing = subprocess.check_output(["ovs-vsctl", "list-br"], text=True, timeout=5).split()
    if set(SWITCHES) & set(existing):
        raise RuntimeError("An existing OVS bridge has the same name")

    network = Mininet(controller=None, link=Link, build=False, autoSetMacs=True)
    try:
        ctrls = {
            cid: network.addController(f"{PREFIX}c{i}", controller=RemoteController, ip=address, port=6633)
            for i, (cid, address) in enumerate(zip(DOMAINS, PLAN["ryu_ips"]), 1)
        }
        switches = {
            i: network.addSwitch(name, cls=OVSSwitch, protocols="OpenFlow10", dpid=f"{i:016x}", failMode="secure")
            for i, name in zip(DPIDS, SWITCHES)
        }
        hosts = {i: network.addHost(f"{PREFIX}h{i}", ip=f"{ip(i)}/24") for i in HOSTS}
        for i, bridge in switches.items():
            network.addLink(bridge, hosts[2 * i - 1])
            network.addLink(bridge, hosts[2 * i])
        for src, dst in LINKS:
            network.addLink(switches[src], switches[dst])

        network.build()
        for i, bridge in switches.items():
            bridge.start([ctrls[switch_domain(i)]])
        if not network.waitConnected(timeout=40, delay=0.3):
            raise RuntimeError("Switches did not connect to controllers")
        for bridge in switches.values():
            subprocess.run(
                ["ovs-ofctl", "-O", "OpenFlow10", "add-flow", bridge.name, "dl_type=0x88cc,actions=CONTROLLER"],
                check=True, timeout=5,
            )
        print("[MININET] Live topology up: 4 domains, 8 OVS switches, 16 hosts", flush=True)
        time.sleep(8)

        for i in DPIDS:
            origin, target = 2 * i - 1, 2 * i
            for _ in range(4):
                if probe(hosts[origin], ip(target))["ok"]:
                    break
            else:
                raise RuntimeError(f"Local hosts unreachable for {label((origin, target))}")

        save("ready.json", {"ok": True})
        for scenario in PLAN["scenarios"]:
            execute_scenario(hosts, scenario)
        wait_file(ROOT / "finish.json", 60)
    finally:
        network.stop()


if __name__ == "__main__":
    run()
