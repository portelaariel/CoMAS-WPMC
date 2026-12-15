"""Controls for the 16-host shadow topology."""
import json
import time
import urllib.request

import lab as lab
from scenarios import SCENARIO_LABELS
from topology_spec import DOMAINS, HOSTS, SWITCHES, domain, flow, ip, label, switch, switch_domain, switch_route, voters

NS = 1_000_000_000
TTL = 12


def flow_predictions(payload, flow):
    src, dst = flow.split("->", 1)
    return [
        row for row in payload.get("predictions", [])
        if row.get("meta", {}).get("nw_src") == src
        and row.get("meta", {}).get("nw_dst") == dst
    ]

def check_topology(process):
    lab.require(process.poll() is None, f"Topology exited before validation: {process.returncode}")


def verify_control(run, plan, process, pool):
    pairs = [tuple(pair) for pair in plan["host_pairs"]]
    traffic = {pair: {} for pair in pairs}
    until = time.monotonic() + 60 + 14 * len(pairs)
    endpoints = [f"http://{address}:6060/predictor/predictions?top=500" for address in plan["predictor_ips"]]
    while time.monotonic() < until:
        check_topology(process)
        for cid, data in zip(DOMAINS, pool.map(lab.fetch, endpoints)):
            for pair in pairs:
                for row in flow_predictions(data, flow(pair)):
                    if not row.get("key", "").startswith("flow:"):
                        continue
                    dpid = row["meta"]["dpid"]
                    lab.require(switch_domain(dpid) == cid, f"Telemetry for s{dpid} arrived through {cid}")
                    previous = traffic[pair].get(dpid)
                    if previous is None or row["observed_bps"] > previous["observed_bps"]:
                        traffic[pair][dpid] = row
        if (run / "control.json").exists() and all(
                set(switch_route(pair)).issubset(traffic[pair]) for pair in pairs):
            break
        time.sleep(.5)
    else:
        missing = {label(pair): sorted(set(switch_route(pair)) - traffic[pair].keys()) for pair in pairs}
        lab.save(run / "control-incomplete.json", missing)
        raise RuntimeError(f"Incomplete TCP observations: {missing}")
    for cid, address in zip(DOMAINS, plan["ryu_ips"]):
        expected = {dpid for dpid in SWITCHES if switch_domain(dpid) == cid}
        lab.require(set(lab.fetch(f"http://{address}:8080/stats/switches")) == expected,
                    f"Ryu for {cid} should control {sorted(expected)}")
    expected_hosts = {ip(host): (domain(host), switch(host)) for host in HOSTS}
    tables = list(pool.map(lab.fetch, [f"http://{address}:7070/flowblocker/domain_table"
                                      for address in plan["blocker_ips"]]))
    for cid, table in zip(DOMAINS, tables):
        learned = {address: (item["cid"], item["dpid"]) for address, item in table["hosts"].items()}
        lab.require(learned == expected_hosts, f"Host bindings differ in {cid}: {learned}")
    snapshots = list(pool.map(lab.fetch, agent_endpoints(plan)))
    lab.require(all(not s["actuation_enabled"] and s["live_attempts"] == 0 for s in snapshots),
                "Control detected enabled or attempted actuation")
    lab.save(run / "control-votes.json", dict(zip(DOMAINS, snapshots)))
    lab.save(run / "discovery.json", dict(zip(DOMAINS, tables)))
    lab.save(run / "control-telemetry.json", {label(pair): values for pair, values in traffic.items()})
    for index, (pair, values) in enumerate(traffic.items(), 1):
        transfer = json.loads((run / f"tcp-{index:02d}.json").read_text())
        counters = transfer["ovs_bytes_delta"]
        lab.require(tuple(transfer["hosts"]) == pair and {int(key) for key in counters} == set(switch_route(pair))
                    and all(delta >= transfer["bytes"] // 2 for delta in counters.values()),
                    f"TCP and OVS counters disagree for {label(pair)}")
        switches = ",".join(f"s{i}" for i in switch_route(pair))
        rate_switches = ",".join(f"s{i}" for i in sorted(values) if values[i]["observed_bps"] > 100_000)
        print(f"[OVS → CoMAS] {label(pair)} | counters and time series on {switches} "
              f"| rate above 100 kbps on {rate_switches or 'no sample'}", flush=True)


def agent_endpoints(plan):
    return [f"http://{address}:6060/predictor/agent" for address in plan["predictor_ips"]]


def collect_decisions(run, topology, pool, endpoints, index, case, window):
    name, veto = case.name, case.veto
    key = flow(case.hosts)
    relevant = voters(case.hosts)
    local = len(relevant) == 1
    source_cid, dest_cid = map(domain, case.hosts)
    expected_domains = set(relevant)
    first = max(time.time_ns() + 350_000_000, window * 4 * NS + 200_000_000)
    window = first // (4 * NS)
    observations = [first] if local else [first, first + round(case.offset_s * NS)]
    expected_roles = ["LOCAL"] if local else ["SOURCE", "DESTINATION"]
    expected_votes = ["MITIGATE" if spike else "NORMAL" for spike in case.spikes]
    if veto:
        expected_votes[-1] = "VETO"
    expected_state = "VETOED" if veto else ("AGREED" if all(case.spikes) else "DISAGREED")
    lab.save(run / f"scenario-{index:03d}.json", {
        "name": name, "hosts": case.hosts, "spikes": case.spikes, "veto": veto,
        "window_id": window, "observation_ns": observations,
    })
    print(f"[SCENARIO] {SCENARIO_LABELS[name]} {label(case.hosts)} | window={window} | synthetic observations", flush=True)
    until = first + TTL * NS
    while time.time_ns() < until:
        check_topology(topology)
        snapshots = dict(zip(DOMAINS, pool.map(lab.fetch, endpoints)))
        lab.require(all(not row["actuation_enabled"] and row["cid"] == cid
                        for cid, row in snapshots.items()), "Unexpected agent or actuation state")
        events = {}
        proposals = {}
        for cid, snapshot in snapshots.items():
            decisions = [e for e in snapshot["decision_events"] if e["flow"] == key
                         and window in e["window_ids"]]
            candidates = [p for p in snapshot["proposals"] if p["flow"] == key and p["window_id"] == window]
            if cid not in expected_domains:
                lab.require(not decisions and not candidates, f"{cid} participated in another domain's flow")
                continue
            event = next((item for item in decisions if item["decision"] == expected_state
                          and item["window_ids"] == [window]), None)
            proposal = next((item for item in candidates
                             if item["observation_ns"] == observations[relevant.index(cid)]), None)
            if event and proposal:
                events[cid], proposals[cid] = event, proposal
        if len(events) == len(relevant):
            ordered_proposals = [proposals[cid] for cid in relevant]
            lab.require([p["proposal"] for p in ordered_proposals] == expected_votes
                        and [p["role"] for p in ordered_proposals] == expected_roles,
                        f"Votes or roles differ for {SCENARIO_LABELS[name]}")
            for p in ordered_proposals:
                print(f"[VOTE] {p['cid']} {p['role']} {p['proposal']} z={p['z_score']:.2f} "
                      f"observed={p['observed_bps']:.0f}bps predicted={p['predicted_bps']:.0f}bps", flush=True)
            for cid, event in events.items():
                lab.require(event["source_cid"] == source_cid and event["destination_cid"] == dest_cid
                            and set(event["relevant_domains"]) == expected_domains
                            and {(p["cid"], p["proposal"]) for p in event["proposals"]}
                            == set(zip(relevant, expected_votes))
                            and event["required_votes"] == len(relevant)
                            and event["mode"] == "shadow" and "authority" not in event
                            and not event["execution"]["attempted"]
                            and not event["execution"]["executed"], f"Unexpected votes or authority for {SCENARIO_LABELS[name]}")
                print(f"[AGENTS] {cid} {expected_state} | shadow mode | executed=false", flush=True)
            observers = sorted(set(DOMAINS) - expected_domains)
            print(f"[DOMAINS] voted={','.join(relevant)} | no_vote={','.join(observers)}", flush=True)
            return window, ordered_proposals, [events[cid] for cid in relevant], observers
        time.sleep(.15)
    raise RuntimeError(f"Missing domain decision for {label(case.hosts)} in {SCENARIO_LABELS[name]}")

def warm_model(url, model):
    print(f"[OLLAMA] Warming up {model} before measurement", flush=True)
    payload = json.dumps({"model": model, "prompt": "", "stream": False,
                          "keep_alive": "5m", "options": {"num_ctx": 2048}}).encode()
    request = urllib.request.Request(url + "/api/generate", data=payload,
                                     headers={"Content-Type": "application/json"})
    with lab.OPENER.open(request, timeout=45) as response:
        lab.require(json.load(response).get("done") is True, "Ollama did not confirm model warm-up")
