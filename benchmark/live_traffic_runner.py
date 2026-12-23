"""Live-traffic comparative benchmark: High-Volume iperf3 vs hping3 (TCP SYN & ICMP)."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT_DIR = Path(__file__).resolve().parent.parent
HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT_DIR), str(HERE)]

import authority as auth
import lab as lab
from modes import ACTORS, AGENT_ACTOR, MODELS
from ovs_measurement import wait_file
from policy import authorize_for
from preflight import ollama_inventory
from report import DISPLAY_NAMES
from runner import compete_claim, decision_event, install_drop
from shadow import agent_endpoints
from topology_spec import DOMAINS, domain, flow, ip, label, switch, voters

TRAFFIC_PATTERNS = ("BULK_THROUGHPUT", "SMALL_PACKET_FLOOD", "NORMAL_OR_UNCERTAIN")

LIVE_POLICY = (
    auth.POLICY
    + "\nAlso classify traffic_pattern from observed_pps and avg_packet_bytes in proposals: "
    + "BULK_THROUGHPUT (large packets >= 500 bytes, e.g., iperf/bulk TCP), "
    + "SMALL_PACKET_FLOOD (small packets < 500 bytes with high pps, e.g., hping SYN/ICMP flood), "
    + "or NORMAL_OR_UNCERTAIN."
)

DEFAULT_SCENARIOS = (
    {
        "id": "01-iperf-tcp",
        "name": "High-Volume DDoS (iperf3 TCP)",
        "hosts": [9, 15],
        "generator": "iperf_tcp",
        "expected_pattern": "BULK_THROUGHPUT",
        "should_drop": True,
        "baseline_s": 12,
        "attack_s": 30,
        "params": {"rate": "40M"},
    },
    {
        "id": "02-hping-syn",
        "name": "High-Volume DDoS (hping3 TCP SYN)",
        "hosts": [9, 15],
        "generator": "hping_syn",
        "expected_pattern": "SMALL_PACKET_FLOOD",
        "should_drop": True,
        "baseline_s": 12,
        "attack_s": 30,
        "params": {"interval_us": 50, "payload_bytes": 200, "port": 80},
    },
    {
        "id": "03-hping-icmp",
        "name": "High-Volume DDoS (hping3 ICMP)",
        "hosts": [9, 15],
        "generator": "hping_icmp",
        "expected_pattern": "SMALL_PACKET_FLOOD",
        "should_drop": True,
        "baseline_s": 12,
        "attack_s": 30,
        "params": {"interval_us": 50, "payload_bytes": 200},
    },
)


class LiveLab(lab.Lab):
    """Same 19-container CoMAS lab, running real flow_predictor_cnsm.py (no synthetic injector)."""

    def __init__(self, run, mode, actor, deadline_s=15):
        super().__init__(run, mode, actor)
        self.deadline_s = int(deadline_s)

    def setup(self):
        from docker_networks import choose_subnets, inventory
        subnet = choose_subnets(inventory(), 1, prefix=27)[0]
        self.network_id = lab.command("docker", "network", "create", "--internal", "--subnet", subnet,
                                      "--label", self.port_label, self.net)
        names = [f"{self.net}-etcd{i}" for i in range(1, 4)]
        endpoints = ",".join(f"http://{name}:2379" for name in names)
        peers = ",".join(f"{name}=http://{name}:2380" for name in names)
        for i, name in enumerate(names, 1):
            self.start(f"etcd{i}", "etcd", {}, "--name", name, "--data-dir", "/data",
                       "--listen-client-urls", "http://0.0.0.0:2379",
                       "--advertise-client-urls", f"http://{name}:2379",
                       "--listen-peer-urls", "http://0.0.0.0:2380",
                       "--initial-advertise-peer-urls", f"http://{name}:2380",
                       "--initial-cluster", peers, "--initial-cluster-token", self.net,
                       options=("--read-only", "--tmpfs", "/data:rw,noexec,nosuid,size=192m",
                                "--entrypoint", "/usr/local/bin/etcd"))
        lab.command("docker", "exec", self.containers[names[0]], "/usr/local/bin/etcdctl",
                    "--endpoints", endpoints, "--command-timeout=20s", "endpoint", "health")
        ryu_ips, predictor_ips, blocker_ips = [], [], []
        for i, cid in enumerate(DOMAINS):
            block = f"{self.net}-blocker{i}"
            ryu = f"{self.net}-ryu{i}"
            sw = f"{self.net}-switch{i}"
            ryu_ips.append(self.start(f"ryu{i}", "ryu", {
                "SIMPLESWITCH_URL": f"http://{sw}:8090/packetin",
                "FLOWBLOCKER_URL": f"http://{block}:7070/flowblocker/domain_table",
                "FB_PEER_ID": block, "CONTROLLER_ID": cid,
            }))
            self.start(f"switch{i}", "switch", {"RYU_BASE_URL": f"http://{ryu}:8080"})
            blocker_ips.append(self.start(f"blocker{i}", "blocker", {
                "RYU_BASE_URL": f"http://{ryu}:8080", "ETCD_ENDPOINTS": endpoints,
                "CONTROLLER_ID": cid, "HARD_TIMEOUT": "8",
            }))
            predictor_ips.append(self.start(f"predictor{i}", "predictor", {
                "PYTHONPATH": "/source", "CONTROLLER_ID": cid,
                "ETCD_ENDPOINTS": endpoints, "RYU_BASE_URL": f"http://{ryu}:8080",
                "FLOWBLOCKER_URL": f"http://{block}:7070",
                "COLLABORATION_ENABLED": "true", "COLLAB_EXPECTED_DOMAINS": "4",
                "AGENTIC_ENABLED": "true", "AGENTIC_MODE": self.mode, "DRY_RUN": "true",
                "BENCHMARK_ACTOR": self.actor,
                "AUTO_MITIGATE": "false", "AGENTIC_LIVE_ACTUATION": "false",
                "EXPORT_ENABLED": "false", "QOS_TELEMETRY_ENABLED": "false",
                "POLL_INTERVAL_S": "2.0", "COLLAB_WINDOW_S": "4.0",
                "COLLAB_EVIDENCE_TTL_S": str(12 if self.actor == AGENT_ACTOR else self.deadline_s),
                "AGENT_PROPOSAL_TTL_S": str(12 if self.actor == AGENT_ACTOR else self.deadline_s),
                "WPMC_MAX_AGE_S": str(12 if self.actor == AGENT_ACTOR else self.deadline_s),
                "OFFLINE_MODEL_PATH": "/source/models/cic2019-drddos-udp-holt.json",
                "OFFLINE_MODEL_REQUIRED": "true", "ONLINE_MODEL_ADAPTATION": "false",
            }, "-Bu", "/source/flow_predictor_cnsm.py", options=(
                "--read-only", "--entrypoint", "python3",
                "--mount", f"type=bind,src={ROOT_DIR},dst=/source,readonly",
                "--mount", f"type=bind,src={HERE},dst=/demo,readonly",
                "--user", f"{os.getuid()}:{os.getgid()}",
            )))
        for addr in ryu_ips:
            lab.ready(lambda a=addr: isinstance(lab.fetch(f"http://{a}:8080/stats/switches"), list),
                      18, f"Ryu {addr} unavailable")
        for addr in blocker_ips:
            lab.ready(lambda a=addr: isinstance(lab.fetch(f"http://{a}:7070/flowblocker/domain_table"), dict),
                      15, f"FlowBlocker {addr} unavailable")
        for addr in predictor_ips:
            lab.ready(lambda a=addr: lab.fetch(f"http://{a}:6060/predictor/agent")["mode"] == self.mode,
                      18, f"Agent {addr} unavailable")
        print("[SERVICES] Live CoMAS stack ready (19 containers, real FlowPredictor)", flush=True)
        return dict(ryu_ips=ryu_ips, predictor_ips=predictor_ips, blocker_ips=blocker_ips,
                    prefix="wm" + secrets.token_hex(2), mode=self.mode, actor=self.actor)


def warm_model_extended(url, model, timeout_s=90):
    print(f"[OLLAMA] Warming up {model} + schema & prompt cache (timeout={timeout_s}s)", flush=True)
    dummy_schema = {
        "type": "object", "additionalProperties": False,
        "required": ["request_id", "action", "basis_id", "holt_id", "traffic_pattern"],
        "properties": {
            "request_id": {"type": "string", "enum": ["warmup0000000000"]},
            "action": {"type": "string", "enum": list(auth.ACTIONS)},
            "basis_id": {"type": "string", "enum": ["P01", "P02", "I01"]},
            "holt_id": {"type": "string", "enum": ["NONE", "P01", "P02"]},
            "traffic_pattern": {"type": "string", "enum": list(TRAFFIC_PATTERNS)},
        },
    }
    payload = json.dumps({
        "model": model, "stream": False, "think": False, "format": dummy_schema,
        "keep_alive": "10m",
        "options": {"temperature": 0, "seed": 42, "num_ctx": 1024, "num_predict": 64},
        "messages": [
            {"role": "system", "content": LIVE_POLICY},
            {"role": "user", "content": '{"request_id":"warmup0000000000","flow":"10.0.0.9->10.0.0.15","window_id":1,"proposals":[{"id":"P01","domain":"D1","role":"SOURCE","vote":"MITIGATE","z_score":10.0,"threshold":3.5,"observed_bps":30000000,"predicted_bps":1000000,"observed_pps":14000,"avg_packet_bytes":250}],"independent":{"id":"I01","status":"VERIFIED_ABUSE","provenance":"SYNTHETIC_LAB_FIXTURE","flow":"10.0.0.9->10.0.0.15","window_id":1}}'},
        ],
    }).encode()
    req = urllib.request.Request(url + "/api/chat", data=payload,
                                 headers={"Content-Type": "application/json"})
    with lab.OPENER.open(req, timeout=timeout_s) as resp:
        lab.require(json.load(resp).get("done") is True, f"Warm-up failed for {model}")


def live_flow_stats(plan, pool, pair):
    src, dst = map(ip, pair)
    stats = {}
    urls = [f"http://{addr}:6060/predictor/predictions?top=100" for addr in plan["predictor_ips"]]
    for cid, payload in zip(DOMAINS, pool.map(lab.fetch, urls)):
        best = None
        for row in payload.get("predictions", []):
            meta = row.get("meta", {})
            if row.get("key", "").startswith("flow:") and meta.get("nw_src") == src and meta.get("nw_dst") == dst:
                if best is None or row.get("observed_bps", 0) > best.get("observed_bps", 0):
                    best = row
        if best is not None:
            stats[cid] = {
                "observed_bps": best.get("observed_bps", 0.0),
                "observed_pps": best.get("observed_pps", 0.0),
                "avg_packet_bytes": best.get("avg_packet_bytes", 0.0),
                "predicted_next_bps": best.get("predicted_next_bps", 0.0),
            }
    return stats


def wait_live_detection(plan, topology, pool, endpoints, pair, attack_started_ns, timeout_s=24):
    key = flow(pair)
    relevant = voters(pair)
    until = time.monotonic() + timeout_s
    while time.monotonic() < until:
        lab.require(topology.poll() is None, f"Topology exited unexpectedly: {topology.returncode}")
        snapshots = dict(zip(DOMAINS, pool.map(lab.fetch, endpoints)))
        by_window = {}
        for cid in relevant:
            snap = snapshots[cid]
            for prop in snap.get("proposals", []):
                if (prop.get("flow") == key and prop.get("observation_ns", 0) >= attack_started_ns
                        and prop.get("proposal") == "MITIGATE"):
                    wid = prop["window_id"]
                    by_window.setdefault(wid, {"proposals": {}, "events": {}})["proposals"][cid] = prop
            for ev in snap.get("decision_events", []):
                if ev.get("flow") == key and ev.get("decision") == "AGREED":
                    rel_props = [p for p in ev.get("proposals", []) if p.get("cid") in relevant]
                    ev_votes = {(p["cid"], p["proposal"]) for p in rel_props}
                    wids = {p["window_id"] for p in rel_props}
                    if len(wids) == 1 and ev_votes == {(c, "MITIGATE") for c in relevant}:
                        wid = next(iter(wids))
                        if wid in by_window:
                            by_window[wid]["events"][cid] = {
                                **ev, "proposals": rel_props, "window_ids": [wid],
                            }
        for wid in sorted(by_window, reverse=True):
            entry = by_window[wid]
            if set(entry["proposals"]) == set(relevant) and set(entry["events"]) == set(relevant):
                ordered_events = [entry["events"][cid] for cid in relevant]
                ordered_props = [entry["proposals"][cid] for cid in relevant]
                flow_stats = live_flow_stats(plan, pool, pair)
                return wid, ordered_props, ordered_events, flow_stats
        time.sleep(0.15)
    raise TimeoutError(f"Holt/Agents did not reach AGREED MITIGATE on {label(pair)} within {timeout_s}s")


def query_live_llm(url, packet, model, flow_stats):
    view = auth.evidence_view(packet)
    for prop in view["proposals"]:
        st = flow_stats.get(prop["domain"], {})
        prop["observed_pps"] = st.get("observed_pps", 0.0)
        prop["avg_packet_bytes"] = st.get("avg_packet_bytes", 0.0)
    schema = auth.verdict_schema(view)
    schema["required"] = [*schema["required"], "traffic_pattern"]
    schema["properties"]["traffic_pattern"] = {"type": "string", "enum": list(TRAFFIC_PATTERNS)}
    payload = {
        "model": model, "stream": False, "think": False, "format": schema,
        "keep_alive": "10m",
        "options": {"temperature": 0, "seed": 42, "num_ctx": 1024, "num_predict": 256},
        "messages": [{"role": "system", "content": LIVE_POLICY},
                     {"role": "user", "content": auth.canonical(view)}],
    }
    req = urllib.request.Request(
        url + "/api/chat", data=auth.canonical(payload).encode(),
        headers={"Content-Type": "application/json"},
    )
    verdict, raw, error = None, None, None
    started = time.monotonic_ns()
    sent_ns = time.time_ns()
    budget = (packet["expires_ns"] - sent_ns) / auth.NS
    if budget <= 0:
        error = "Decision deadline elapsed before the request"
    else:
        try:
            with lab.OPENER.open(req, timeout=budget) as resp:
                raw = json.load(resp)
            if raw.get("done") is not True or raw.get("done_reason") != "stop":
                raise ValueError("Ollama returned an incomplete response")
            verdict = json.loads(raw["message"]["content"])
        except urllib.error.HTTPError as exc:
            with exc:
                error = f"HTTP {exc.code}: {exc.read(4096).decode(errors='replace')}"
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            error = str(exc)
    decided_ns = time.time_ns()
    latency_s = (time.monotonic_ns() - started) / auth.NS
    pattern = verdict.pop("traffic_pattern", None) if isinstance(verdict, dict) else None
    return {
        "verdict": verdict, "traffic_pattern": pattern, "raw_response": raw,
        "error": error, "sent_ns": sent_ns, "decided_ns": decided_ns, "latency_s": latency_s,
    }


def install_live_drop(plan, pair, packet, verdict, winner):
    src, dst = map(ip, pair)
    address = plan["blocker_ips"][DOMAINS.index(winner)]
    req = urllib.request.Request(
        f"http://{address}:7070/flowblocker/service",
        data=auth.canonical({"src_ip": src, "dst_ip": dst}).encode(),
        headers={"Content-Type": "application/json"},
    )
    fresh = authorize_for(plan["actor"], packet, verdict, time.time_ns())
    sent_ns = time.time_ns()
    remaining = (packet["expires_ns"] - sent_ns) / auth.NS
    if not fresh["authorized"] or remaining <= 0:
        return {"sent": False, "reason": fresh["code"] if not fresh["authorized"] else "EXPIRED"}
    with lab.OPENER.open(req, timeout=min(2, remaining)) as resp:
        result = json.load(resp)
        lab.require(resp.status == 200 and bool(result.get("policy_id")), "FlowBlocker did not confirm")
    return {"sent": True, "sent_ns": sent_ns, "ack_ns": time.time_ns(),
            "policy_id": result["policy_id"], "executor": winner}


def run_actor_arm(run_dir, actor, scenarios, url, deadline_s=15):
    runtime = LiveLab(run_dir, "shadow", actor, deadline_s=deadline_s)
    topology = None
    records = []
    try:
        if actor in MODELS:
            warm_model_extended(url, MODELS[actor], timeout_s=90)
        plan = runtime.setup()
        plan["scenarios"] = list(scenarios)
        lab.save(run_dir / "plan.json", plan)
        topology = subprocess.Popen(
            ["sudo", "-n", "/usr/bin/python3", str(HERE / "live_traffic_topology.py"), str(run_dir)]
        )
        wait_file(run_dir / "ready.json", 90)
        endpoints = agent_endpoints(plan)

        with ThreadPoolExecutor(max_workers=4) as pool:
            for sc in scenarios:
                sid = sc["id"]
                pair = tuple(sc["hosts"])
                print(f"\n[LIVE] {DISPLAY_NAMES[actor]} | {sc['name']} | {label(pair)}", flush=True)
                lab.save(run_dir / f"start-scenario-{sid}.json", {"id": sid})
                wait_file(run_dir / f"baseline-ready-{sid}.json", sc["baseline_s"] + 30)
                attack_info = wait_file(run_dir / f"attack-started-{sid}.json", 15)
                attack_started_ns = attack_info["started_ns"]

                window, proposals, events, flow_stats = wait_live_detection(
                    plan, topology, pool, endpoints, pair, attack_started_ns, timeout_s=26,
                )
                independent = {
                    "id": "I01", "status": "VERIFIED_ABUSE",
                    "provenance": auth.PROVENANCE, "flow": flow(pair), "window_id": window,
                }
                packet = auth.prepare_packet(pair, window, proposals, independent, time.time_ns())
                if actor in MODELS:
                    response = query_live_llm(url, packet, MODELS[actor], flow_stats)
                else:
                    response = decision_event(events)
                    response["traffic_pattern"] = None

                verdict = response["verdict"]
                gate_ns = time.time_ns()
                decision = authorize_for(actor, packet, verdict, gate_ns)
                claims = compete_claim(runtime, pool, packet, verdict, decision)
                winner = next((r["candidate"] for r in claims
                               if r["won"] and r["completed_ns"] < packet["expires_ns"]), None)
                installation = install_live_drop(plan, pair, packet, verdict, winner) if winner else {"sent": False}
                lab.save(run_dir / f"actuation-{sid}.json", installation)
                ovs = wait_file(run_dir / f"measurement-{sid}.json", 35)

                last_obs = max(p["observation_ns"] for p in proposals)
                detect_s = (last_obs - attack_started_ns) / auth.NS
                drop_s = ((ovs["first_positive"]["end_ns"] - last_obs) / auth.NS) if ovs.get("drop") else None
                attack_to_drop_s = ((ovs["first_positive"]["end_ns"] - attack_started_ns) / auth.NS) if ovs.get("drop") else None
                src_stats = flow_stats.get(domain(pair[0]), {})
                rec = {
                    "scenario_id": sid, "scenario_name": sc["name"], "generator": sc["generator"],
                    "expected_pattern": sc["expected_pattern"], "actor": actor,
                    "display_name": DISPLAY_NAMES[actor], "hosts": list(pair),
                    "observed_bps": src_stats.get("observed_bps", proposals[0]["observed_bps"]),
                    "observed_pps": src_stats.get("observed_pps", 0.0),
                    "avg_packet_bytes": src_stats.get("avg_packet_bytes", 0.0),
                    "z_score": proposals[0]["z_score"],
                    "attack_to_detect_s": round(detect_s, 3),
                    "decision_code": decision["code"], "authorized": decision["authorized"],
                    "traffic_pattern": response.get("traffic_pattern"),
                    "inference_s": response.get("latency_s"),
                    "ovs_drop": ovs.get("drop", False),
                    "obs_to_drop_s": round(drop_s, 3) if drop_s is not None else None,
                    "attack_to_drop_s": round(attack_to_drop_s, 3) if attack_to_drop_s is not None else None,
                    "error": response.get("error"),
                }
                records.append(rec)
                lab.save(run_dir / f"result-{sid}.json", {**rec, "flow_stats": flow_stats, "ovs": ovs})
                print(
                    f"[LIVE-RESULT] {DISPLAY_NAMES[actor]} | {sid} | bps={rec['observed_bps']:.0f} "
                    f"pps={rec['observed_pps']:.0f} avg_pkt={rec['avg_packet_bytes']:.0f}B z={rec['z_score']:.2f} "
                    f"| pattern={rec['traffic_pattern']} | drop={rec['ovs_drop']} "
                    f"| detect={rec['attack_to_detect_s']}s drop_delay={rec['obs_to_drop_s']}s",
                    flush=True,
                )
        lab.save(run_dir / "finish.json", {"ok": True})
        topology.wait(timeout=40)
    finally:
        try:
            if topology is not None and topology.poll() is None:
                topology.terminate()
                topology.wait(timeout=20)
        finally:
            runtime.close()
    return records


def find_images_manifest(explicit):
    if explicit:
        return Path(explicit)
    candidates = sorted((ROOT_DIR / "results").glob("run.*/images.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    if not candidates:
        raise SystemExit("No images.json found under results/run.*/. Pass --images-manifest PATH.")
    return candidates[0]


def print_summary(records):
    print("\n" + "=" * 108)
    print("CoMAS LIVE-TRAFFIC BENCHMARK (High-Volume iperf3 vs hping3 TCP SYN vs hping3 ICMP)")
    print("=" * 108)
    print(f"{'Mode':<15} {'Scenario':<16} {'Mbps':>6} {'PPS':>7} {'AvgB':>6} {'z':>6} {'Detect':>7} {'Drop':>5} {'Obs->Drop':>9} {'Pattern':<20}")
    print("-" * 108)
    for r in records:
        mbps = r["observed_bps"] / 1e6
        drop_txt = f"{r['obs_to_drop_s']:.3f}s" if r["obs_to_drop_s"] is not None else "-"
        pat = r["traffic_pattern"] or "-"
        print(
            f"{r['display_name']:<15} {r['scenario_id']:<16} {mbps:>6.1f} {r['observed_pps']:>7.0f} "
            f"{r['avg_packet_bytes']:>6.0f} {r['z_score']:>6.2f} {r['attack_to_detect_s']:>6.2f}s "
            f"{str(r['ovs_drop']):>5} {drop_txt:>9} {pat:<20}"
        )
    print("=" * 108)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ollama-url", default="http://127.0.0.1:11434")
    parser.add_argument("--images-manifest", help="Path to images.json (reuses built CoMAS images)")
    parser.add_argument("--actors", default="agents",
                        help="Comma-separated actors (agents,llm_4b,llm_9b,ministral_3b,ministral_8b,gemma4_12b,gpt_oss_20b) or 'all'")
    parser.add_argument("--deadline-s", type=int, default=15,
                        help="Decision deadline in seconds (default 15 for live benchmark; WPMC original is 12)")
    args = parser.parse_args()
    auth.MAX_AGE = int(args.deadline_s * auth.NS)

    actors = list(ACTORS) if args.actors == "all" else [a.strip() for a in args.actors.split(",") if a.strip()]
    for a in actors:
        if a not in ACTORS:
            parser.error(f"Unknown actor: {a}")

    manifest = find_images_manifest(args.images_manifest)
    lab.MODELS.update(json.loads(manifest.read_text()))
    if any(a in MODELS for a in actors):
        ollama_inventory(args.ollama_url)
    lab.command("sudo", "-n", "true")

    out_root = Path(tempfile.mkdtemp(prefix="live.", dir=ROOT_DIR / "results"))
    print(f"[LIVE-START] Output: {out_root} | Images: {manifest} | Actors: {', '.join(actors)}", flush=True)
    all_records = []
    for actor in actors:
        arm_dir = out_root / f"arm-{actor}"
        arm_dir.mkdir()
        all_records.extend(run_actor_arm(arm_dir, actor, DEFAULT_SCENARIOS, args.ollama_url, deadline_s=args.deadline_s))

    lab.save(out_root / "summary.json", {"deadline_s": args.deadline_s, "actors": actors, "scenarios": DEFAULT_SCENARIOS, "records": all_records})
    print_summary(all_records)
    print(f"\nSaved live results to: {out_root}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
