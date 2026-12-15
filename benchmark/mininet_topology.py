"""Isolated Mininet topology with four controllers and per-flow TCP controls."""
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
from ovs_measurement import monitor_live
from topology_spec import DOMAINS, HOSTS, LINKS, PATHS, SWITCHES as DPIDS, ip, label, switch_domain, switch_route

ROOT = Path(sys.argv[1])
PLAN = json.loads((ROOT / "plan.json").read_text())
PREFIX = PLAN["prefix"]
OWNER = int(os.environ["SUDO_UID"]), int(os.environ["SUDO_GID"])
SWITCHES = [f"{PREFIX}s{i}" for i in DPIDS]
PAIRS = [tuple(pair) for pair in PLAN["host_pairs"]]
IP_PAIRS = {tuple(map(ip, pair)) for pair in PAIRS}


def save(name, value):
    tmp = ROOT / (name + ".tmp")
    tmp.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n")
    os.chown(tmp, *OWNER)
    tmp.rename(ROOT / name)


def probe(host, address):
    result = host.popen(["ping", "-c", "1", "-W", "1", address],
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    output, _ = result.communicate(timeout=5)
    return {"ok": result.returncode == 0, "output": output}


def scoped_drop_rules():
    found = {}
    for switch in SWITCHES:
        result = subprocess.check_output(["ovs-ofctl", "-O", "OpenFlow10", "dump-flows", switch],
                                         text=True, timeout=5)
        matches = []
        for line in result.splitlines():
            if not line.rstrip().endswith("actions=drop"):
                continue
            fields = dict(re.findall(r"\b(nw_src|nw_dst)=([0-9.]+)(?=[ ,])", line))
            if (fields.get("nw_src"), fields.get("nw_dst")) in IP_PAIRS:
                matches.append(line.strip())
        found[switch] = matches
    return found


def flow_bytes(pair):
    src, dst = map(ip, pair)
    totals = {}
    for dpid in switch_route(pair):
        output = subprocess.check_output(
            ["ovs-ofctl", "-O", "OpenFlow10", "dump-flows", f"{PREFIX}s{dpid}"],
            text=True, timeout=5,
        )
        count = 0
        for line in output.splitlines():
            fields = dict(re.findall(r"\b(nw_src|nw_dst|n_bytes)=([0-9.]+)(?=[ ,])", line))
            if fields.get("nw_src") == src and fields.get("nw_dst") == dst:
                count += int(fields["n_bytes"])
        totals[dpid] = count
    return totals


def execute_tcp(source, dest, pair, index):
    before = flow_bytes(pair)
    server = dest.popen(["iperf3", "-s", "-1", "-B", dest.IP()],
                        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    client = None
    try:
        time.sleep(.4)
        client = source.popen(["iperf3", "-c", dest.IP(), "-b", "1M", "-t", "8", "-J"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        out, err = client.communicate(timeout=18)
        if client.returncode:
            save(f"tcp-failure-{index:02d}.json", {"hosts": pair, "stdout": out, "stderr": err,
                                                "returncode": client.returncode})
            raise RuntimeError(f"iperf3 failed for {label(pair)}: {err or out}")
        report = json.loads(out)
        received = report["end"]["sum_received"]["bytes"]
        if received <= 0:
            raise RuntimeError(f"No TCP bytes received for {label(pair)}")
        after = flow_bytes(pair)
        counters = {dpid: after[dpid] - before[dpid] for dpid in before}
        save(f"tcp-{index:02d}.json", {"hosts": pair, "bytes": received, "iperf": report,
                                       "ovs_bytes_delta": counters})
        if any(delta < received // 2 for delta in counters.values()):
            raise RuntimeError(f"OVS counters did not confirm the full route for {label(pair)}: {counters}")
        print(f"[TRAFFIC] {label(pair)} | {'→'.join(f's{i}' for i in switch_route(pair))} | {received} TCP bytes", flush=True)
    finally:
        for process in (client, server):
            if process is not None and process.poll() is None:
                process.terminate()
                process.wait(timeout=4)


def interrupt(_sig, _frame):
    raise KeyboardInterrupt("Demonstration interrupted")


def run():
    setLogLevel("warning")
    signal.signal(signal.SIGHUP, interrupt)
    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGINT, interrupt)
    if not PAIRS or len(set(PAIRS)) != len(PAIRS) or not set(PAIRS).issubset(PATHS):
        raise RuntimeError("Test plan contains invalid host pairs")
    existing = subprocess.check_output(["ovs-vsctl", "list-br"], text=True, timeout=5).split()
    if set(SWITCHES) & set(existing):
        raise RuntimeError("An existing OVS bridge has the same name")
    network = Mininet(controller=None, link=Link, build=False, autoSetMacs=True)
    try:
        ctrls = {cid: network.addController(f"{PREFIX}c{i}", controller=RemoteController, ip=address, port=6633)
                 for i, (cid, address) in enumerate(zip(DOMAINS, PLAN["ryu_ips"]), 1)}
        switches = {i: network.addSwitch(name, cls=OVSSwitch, protocols="OpenFlow10",
                                         dpid=f"{i:016x}", failMode="secure")
                    for i, name in zip(DPIDS, SWITCHES)}
        hosts = {i: network.addHost(f"{PREFIX}h{i}", ip=f"{ip(i)}/24") for i in HOSTS}
        for i, bridge in switches.items():
            network.addLink(bridge, hosts[2 * i - 1])
            network.addLink(bridge, hosts[2 * i])
        for source, target in LINKS:
            network.addLink(switches[source], switches[target])
        network.build()
        for i, bridge in switches.items():
            bridge.start([ctrls[switch_domain(i)]])
        if not network.waitConnected(timeout=40, delay=.3):
            raise RuntimeError("The eight switches did not connect to their controllers")
        for bridge in switches.values():
            subprocess.run(["ovs-ofctl", "-O", "OpenFlow10", "add-flow", bridge.name,
                            "dl_type=0x88cc,actions=CONTROLLER"], check=True, timeout=5)
        print("[MININET] 4 domains, 8 OVS switches, 16 hosts", flush=True)
        for domain in DOMAINS:
            members = [i for i in DPIDS if switch_domain(i) == domain]
            print(f"[TOPOLOGY] {domain} | " + " | ".join(
                f"s{i}: h{2*i-1},h{2*i}" for i in members), flush=True)
        time.sleep(8)

        # Run local ARP discovery for all 16 hosts before the TCP controls.
        for i in DPIDS:
            origin, target = 2 * i - 1, 2 * i
            for attempt in range(4):
                if probe(hosts[origin], ip(target))["ok"]:
                    break
            else:
                raise RuntimeError(f"Local hosts unreachable for {label((origin, target))}")
        for index, pair in enumerate(PAIRS, 1):
            origin, target = pair
            for attempt in range(4):
                if probe(hosts[origin], ip(target))["ok"]:
                    break
            else:
                raise RuntimeError(f"Control hosts unreachable for {label(pair)}")
            execute_tcp(hosts[origin], hosts[target], pair, index)

        before = scoped_drop_rules()
        if any(before.values()):
            raise RuntimeError("Control detected a DROP for one of the pairs")
        save("control.json", {"hosts": PAIRS, "drop": before})
        if PLAN.get("live_cases"):
            monitor_live(ROOT, PLAN["live_cases"], hosts, PREFIX, probe, scoped_drop_rules, save)

        limit = time.monotonic() + PLAN["max_wait_after_control_s"]
        while not (ROOT / "verify.json").is_file() and time.monotonic() < limit:
            time.sleep(.15)
        if not (ROOT / "verify.json").is_file():
            raise TimeoutError("The orchestrator did not finish the decision phase")
        after = scoped_drop_rules()
        ping = {label((origin, target)): probe(hosts[origin], ip(target)) for origin, target in PAIRS}
        save("ovswitch.json", {"drop": after, "ping": ping})
        if any(after.values()) or not all(item["ok"] for item in ping.values()):
            raise RuntimeError("Unexpected forwarding after recovery")
        print(f"[OVS] {len(ping)} tested pairs reachable; no remaining DROP rules", flush=True)
    finally:
        network.stop()


if __name__ == "__main__":
    run()
