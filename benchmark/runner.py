"""Paired benchmark of temporary mitigation in Mininet."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

import authority as auth
import lab as lab
from scenarios import BLOCKS, SCENARIO_LABELS
from modes import MODELS, ORDERS
from preflight import ollama_inventory
from ovs_measurement import wait_file
from policy import authorize_for
from report import DISPLAY_NAMES, compare, print_report
from source_metadata import source_metadata
from topology_spec import DOMAINS, domain, domain_route, flow, ip, label, switch, switch_route
from shadow import agent_endpoints, collect_decisions, verify_control, warm_model

PARENT = lab.REPO / "results"
CASES = tuple(case for block in BLOCKS for case in block)


def query(url, packet, model):
    view = auth.evidence_view(packet)
    payload = {
        "model": model, "stream": False, "think": False, "format": auth.verdict_schema(view),
        "keep_alive": "5m",
        "options": {"temperature": 0, "seed": 42, "num_ctx": 2048, "num_predict": 256},
        "messages": [{"role": "system", "content": auth.POLICY},
                     {"role": "user", "content": auth.canonical(view)}],
    }
    request = urllib.request.Request(
        url + "/api/chat", data=auth.canonical(payload).encode(),
        headers={"Content-Type": "application/json"},
    )
    verdict, raw = None, None
    started = time.monotonic_ns()
    sent_ns = time.time_ns()
    budget = (packet["expires_ns"] - sent_ns) / auth.NS
    error = None
    if budget <= 0:
        error = "Decision deadline elapsed before the request"
    else:
        try:
            with lab.OPENER.open(request, timeout=budget) as response:
                raw = json.load(response)
            if raw.get("done") is not True or raw.get("done_reason") != "stop":
                raise ValueError("Ollama returned an incomplete response")
            if raw.get("model") != model:
                raise ValueError(f"Ollama returned a different model: {raw.get('model')!r}")
            verdict = json.loads(raw["message"]["content"])
        except urllib.error.HTTPError as exc:
            with exc:
                error = f"HTTP {exc.code}: {exc.read(4096).decode(errors='replace')}"
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            error = str(exc)
    decided_ns = time.time_ns()
    latency_s = (time.monotonic_ns() - started) / auth.NS
    return {
        "verdict": verdict, "raw_response": raw, "error": error,
        "sent_ns": sent_ns, "decided_ns": decided_ns, "latency_s": latency_s,
        "remaining_s": (packet["expires_ns"] - decided_ns) / auth.NS,
    }


def compete_claim(runtime, pool, packet, verdict, decision):
    if not decision["authorized"]:
        return []
    blob = auth.canonical([packet, verdict])

    def attempt(cid):
        worker = runtime.containers[f"{runtime.net}-predictor{DOMAINS.index(cid)}"]
        try:
            command = ["docker", "exec", "-i", worker, "python3", "-B", "/demo/claim.py"]
            proc = subprocess.run(command, input=blob, text=True, capture_output=True,
                                  check=True, timeout=8)
            return {"candidate": cid, **json.loads(proc.stdout)}
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            return {"candidate": cid, "won": False, "degraded": True,
                    "reason": getattr(exc, "stderr", None) or str(exc)}

    results = list(pool.map(attempt, decision["relevant_domains"]))
    winners = [row for row in results if row["won"]]
    lab.require(len(winners) <= 1, "ETCD claim was won by more than one coordinator")
    if winners:
        lab.require(winners[0]["candidate"] == winners[0]["coordinator"],
                    "The claim holder differs from the candidate")
        lab.require(all(row.get("coordinator") == winners[0]["candidate"]
                        for row in results if not row.get("degraded") and "coordinator" in row),
                    "Candidates disagree on the claim holder")
    return results


def install_drop(plan, case, packet, verdict, winner):
    if (plan["mode"] != "shadow" or case not in CASES or list(case.hosts) != packet["hosts"]
            or packet["flow"] != flow(case.hosts) or winner not in set(map(domain, case.hosts))):
        raise RuntimeError("Request outside the isolated topology")
    src, dst = map(ip, case.hosts)
    address = plan["blocker_ips"][DOMAINS.index(winner)]
    table = lab.fetch(f"http://{address}:7070/flowblocker/domain_table")["hosts"]
    for host in case.hosts:
        learned = table.get(ip(host), {})
        lab.require((learned.get("cid"), learned.get("dpid")) == (domain(host), switch(host)),
                    "Host binding changed before the DROP")
    request = urllib.request.Request(
        f"http://{address}:7070/flowblocker/service",
        data=auth.canonical({"src_ip": src, "dst_ip": dst}).encode(),
        headers={"Content-Type": "application/json"},
    )
    fresh = authorize_for(plan["actor"], packet, verdict, time.time_ns())
    sent_ns = time.time_ns()
    remaining = (packet["expires_ns"] - sent_ns) / auth.NS
    if not fresh["authorized"] or remaining <= 0:
        return {"sent": False, "reason": fresh["code"] if not fresh["authorized"] else "EXPIRED"}
    with lab.OPENER.open(request, timeout=min(2, remaining)) as response:
        result = json.load(response)
        lab.require(response.status == 200 and bool(result.get("policy_id")),
                    "FlowBlocker did not confirm the rule")
    return {"sent": True, "sent_ns": sent_ns, "ack_ns": time.time_ns(),
            "policy_id": result["policy_id"], "executor": winner}



def decision_event(events):
    # The decision timestamp is the first instant when both reports are available.
    event = max(events, key=lambda row: row["evaluated_ns"])
    return {"verdict": event, "decided_ns": event["evaluated_ns"], "sent_ns": None, "latency_s": None}


def measure(packet, response, claims, request, ovs):
    last = max(row["observation_ns"] for row in packet["proposals"])
    decided = response["decided_ns"]
    server = response.get("raw_response") or {}
    result = {"last_observation_to_decision_s": (decided - last) / auth.NS,
              "inference_s": response["latency_s"],
              "ollama_load_ns": server.get("load_duration"),
              "prompt_tokens": server.get("prompt_eval_count"),
              "completion_tokens": server.get("eval_count")}
    if not ovs["drop"]:
        return result
    observed = ovs["first_positive"]["end_ns"]
    winner = next(row for row in claims if row["won"])
    lab.require(last <= decided <= winner["completed_ns"] <= request["sent_ns"] <= observed,
                "Unexpected timestamp order")
    result.update(
        last_observation_to_drop_s=(observed - last) / auth.NS,
        decision_to_drop_s=(observed - decided) / auth.NS,
        decision_to_claim_s=(winner["completed_ns"] - decided) / auth.NS,
        request_flowblocker_to_drop_s=(observed - request["sent_ns"]) / auth.NS,
    )
    if response["sent_ns"] is not None:
        result["request_llm_to_drop_s"] = (observed - response["sent_ns"]) / auth.NS
    return result


def run_case(run, runtime, topology, pool, endpoints, index, case, window, url, plan):
    actor = plan["actor"]
    print(f"[BENCHMARK] {DISPLAY_NAMES[actor]} | {SCENARIO_LABELS[case.name]} | {label(case.hosts)} | "
          f"{'→'.join(domain_route(case.hosts))} | expected DROP={case.should_drop}", flush=True)
    lab.save(run / f"start-probe-{index:02d}.json", {"hosts": case.hosts})
    armed = wait_file(run / f"probe-ready-{index:02d}.json", 12)
    lab.require(tuple(armed["hosts"]) == case.hosts, "The probe confirmed a different flow")
    window, proposals, events, _ = collect_decisions(
        run, topology, pool, endpoints, index, case, window + 1,
    )
    independent = case.independent(window, proposals[0]["flow"])
    packet = auth.prepare_packet(case.hosts, window, proposals, independent, time.time_ns())
    response = query(url, packet, MODELS[actor]) if actor in MODELS else decision_event(events)
    verdict = response["verdict"]
    gate_checked_ns = time.time_ns()
    decision = authorize_for(actor, packet, verdict, gate_checked_ns)
    if actor in MODELS:
        raw_action = verdict.get("action") if isinstance(verdict, dict) else None
        valid = raw_action in auth.ACTIONS and decision["code"] not in {
            "INVALID_VERDICT", "INVALID_EVIDENCE", "EXPIRED", "PACKET_MISMATCH",
        }
    else:
        state = verdict["decision"]
        raw_action = "MITIGATE" if state == "AGREED" else ("NO_MITIGATION" if state == "VETOED" else "ABSTAIN")
        valid = decision["code"] not in {"INVALID_AGENT_EVENT", "INVALID_EVIDENCE", "EXPIRED", "AGENT_VOTE_MISMATCH"}
    print(f"[VERDICT] {DISPLAY_NAMES[actor]} | {raw_action} | gate={decision['code']}", flush=True)
    claims = compete_claim(runtime, pool, packet, verdict, decision)
    winner = next((row["candidate"] for row in claims
                   if row["won"] and row["completed_ns"] < packet["expires_ns"]), None)
    result = {
        "case": case.name, "actor": actor, "hosts": case.hosts, "should_drop": case.should_drop,
        "packet": packet, "agent_events": events, "response": response, "decision": decision,
        "raw_action": raw_action, "valid_verdict": valid, "claims": claims,
        "gate_checked_ns": gate_checked_ns,
    }
    path = run / f"trial-{index:02d}.json"
    lab.save(path, result)
    installation = install_drop(plan, case, packet, verdict, winner) if winner else {"sent": False}
    lab.save(run / f"actuation-{index:02d}.json", installation)
    ovs = wait_file(run / f"measurement-{index:02d}.json", 22)
    lab.require(tuple(ovs["hosts"]) == case.hosts and ovs["drop"] == installation["sent"],
                "The request disagrees with the OVS measurement")
    measurement = measure(packet, response, claims, installation, ovs)
    drop_s = measurement.get("last_observation_to_drop_s")
    drop_time = f"{drop_s:.3f}s" if drop_s is not None else "-"
    print(f"[RESULT] {DISPLAY_NAMES[actor]} | {label(case.hosts)} | drop={ovs['drop']} "
          f"| observation-to-decision={measurement['last_observation_to_decision_s']:.3f}s "
          f"| observation-to-drop={drop_time}", flush=True)
    lab.save(path, {**result, "installation": installation, "ovs": ovs, "timings": measurement})
    return window


def run_arm(run, actor, cases, url):
    started = time.monotonic_ns()
    runtime = lab.Lab(run, "shadow", actor)
    topology = None
    try:
        if actor in MODELS:
            try:
                warm_model(url, MODELS[actor])
            except (OSError, ValueError, RuntimeError) as exc:
                lab.save(run / "warmup.json", {"model": MODELS[actor], "error": str(exc)})
                print(f"[OLLAMA] Warm-up failed for {MODELS[actor]}: {exc}", flush=True)
        plan = runtime.setup()
        plan.update(host_pairs=[case.hosts for case in cases], live_cases=[case.hosts for case in cases],
                    max_wait_after_control_s=60)
        lab.save(run / "plan.json", plan)
        topology = subprocess.Popen(["sudo", "-n", "/usr/bin/python3", str(lab.HERE / "mininet_topology.py"), str(run)])
        endpoints = agent_endpoints(plan)
        window = 0
        with ThreadPoolExecutor(max_workers=4) as pool:
            verify_control(run, plan, topology, pool)
            for index, case in enumerate(cases, 1):
                window = run_case(run, runtime, topology, pool, endpoints, index, case, window, url, plan)
        lab.save(run / "verify.json", {"actor": actor})
        lab.require(topology.wait(timeout=60) == 0 and (run / "ovswitch.json").is_file(),
                    "OVS did not confirm forwarding after recovery")
        results = [json.loads(path.read_text()) for path in sorted(run.glob("trial-*.json"))]
    finally:
        try:
            if topology is not None and topology.poll() is None:
                topology.terminate()
                topology.wait(timeout=25)
        finally:
            runtime.close()
    lab.save(run / "complete.json", {"actor": actor, "wall_s": (time.monotonic_ns() - started) / auth.NS,
                              "cases": len(results)})
    return results


def reusable_arm(section, actor, cases):
    if not (section / "complete.json").is_file():
        return None
    paths = sorted(section.glob("trial-*.json"))
    rows = [json.loads(path.read_text()) for path in paths]
    expected = [(case.name, case.hosts, case.should_drop) for case in cases]
    got = [(row["case"], tuple(row["hosts"]), row["should_drop"]) for row in rows]
    lab.require(got == expected and all(row["actor"] == actor and "ovs" in row for row in rows),
                f"Incompatible data in {section.name}")
    # Retain deadline misses when the model was reachable. Repeat an arm if
    # warm-up failed and the server never responded to a decision request.
    outage = (section / "warmup.json").is_file() and all(
        row["response"].get("error") and row["response"].get("raw_response") is None for row in rows
    )
    return None if outage else rows


def archive_arm(run, section):
    previous = run / "previous-attempts"
    previous.mkdir(exist_ok=True)
    destination = Path(tempfile.mkdtemp(prefix=section.name + "-", dir=previous))
    # The new directory is empty and has been reserved by mkdtemp.
    section.rename(destination / section.name)
    print(f"[RESUME] Previous attempt retained at {destination}", flush=True)


def interrupt(_sig, _frame):
    raise KeyboardInterrupt("Session ended")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ollama-url", default="http://127.0.0.1:11434")
    command = parser.add_mutually_exclusive_group()
    command.add_argument("--plan", action="store_true")
    command.add_argument("--resume", metavar="RUN",
                         help="reuse completed modes and repeat modes with missing data")
    command.add_argument("--report", metavar="RUN", help="show a completed run in English")
    args = parser.parse_args()
    if args.report:
        if not re.fullmatch(r"benchmark-[a-z0-9_]+", args.report):
            parser.error("--report expects the saved run name")
        report_path = PARENT / args.report / "summary.json"
        try:
            saved = json.loads(report_path.read_text())
        except (OSError, ValueError) as exc:
            parser.error(f"could not read the completed run: {exc}")
        print_report(saved, args.report)
        return 0
    orders = ORDERS
    if args.plan:
        for block, (cases, actors) in enumerate(zip(BLOCKS, orders), 1):
            for case in cases:
                print(block, " -> ".join(DISPLAY_NAMES[a] for a in actors), SCENARIO_LABELS[case.name], label(case.hosts), case.should_drop)
        return 0
    source = source_metadata(lab.REPO)
    expected_source = os.environ.get("WPMC_SOURCE_METADATA")
    if expected_source is not None:
        lab.require(json.loads(expected_source) == source,
                    "The CoMAS source changed during setup. Start a new run.")
    if source["source_dirty"]:
        print("[SOURCE] Local changes are included. The source fingerprint will be recorded.", flush=True)
    ollama_version, installed = ollama_inventory(args.ollama_url)
    builds = {actor: installed[model] for actor, model in MODELS.items()}
    lab.command("sudo", "-n", "true")
    PARENT.mkdir(parents=True, exist_ok=True)
    with (PARENT / "benchmark.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        started = time.monotonic_ns()
        protocol = {
            **source,
            "models": builds, "ollama_version": ollama_version,
            "max_generation_tokens": 256, "images": lab.MODELS,
            "environment": json.loads(Path(os.environ["WPMC_ENVIRONMENT"]).read_text())
                if os.environ.get("WPMC_ENVIRONMENT") else None,
            "policy": auth.POLICY, "policy_language": auth.POLICY_LANGUAGE,
            "policy_sha256": auth.digest(auth.POLICY),
            "comparison": "Native domain-agent votes versus LLM decisions checked against synthetic "
                          "corroboration; both use the same claim, FlowBlocker and OVS path",
            "blocks": [{"order": order, "scenarios": [case.__dict__ for case in cases]}
                       for cases, order in zip(BLOCKS, orders)],
        }
        if args.resume:
            lab.require(re.fullmatch(r"benchmark-[a-z0-9_]+", args.resume),
                        "Enter the run name")
            run = PARENT / args.resume
            lab.require(run.is_dir() and not run.is_symlink() and not (run / "summary.json").exists(),
                        "Resume requires an existing incomplete run")
            saved = json.loads((run / "protocol.json").read_text())
            lab.require(auth.digest(saved) == auth.digest(protocol),
                        "The source or benchmark configuration changed since the start")
        else:
            run = Path(tempfile.mkdtemp(prefix="benchmark-", dir=PARENT))
            lab.save(run / "protocol.json", protocol)
        print(f"[START] Paired benchmark | {run}", flush=True)
        observations = []
        reused = []
        accepted_wall_s = 0.0
        for block, (cases, actors) in enumerate(zip(BLOCKS, orders), 1):
            for actor in actors:
                section = run / f"block-{block}-{actor}"
                rows = reusable_arm(section, actor, cases) if args.resume else None
                if rows is not None:
                    print(f"[RESUME] Reused {section.name}", flush=True)
                    reused.append(section.name)
                else:
                    lab.command("sudo", "-n", "true")
                    if section.exists():
                        archive_arm(run, section)
                    section.mkdir()
                    print(f"[BLOCK] {block} | {DISPLAY_NAMES[actor]} | fresh Mininet, ETCD and services", flush=True)
                    rows = run_arm(section, actor, cases, args.ollama_url)
                    if reusable_arm(section, actor, cases) is None:
                        raise RuntimeError(f"{section.name} did not receive an Ollama response after warm-up failed")
                observations.extend(rows)
                accepted_wall_s += json.loads((section / "complete.json").read_text())["wall_s"]
        lab.require(len(observations) == len(CASES) * len(orders[0]),
                    "The benchmark has missing trials")
        summary = compare(observations)
        summary["model_names"] = {actor: model["name"] for actor, model in builds.items()}
        elapsed = (time.monotonic_ns() - started) / auth.NS
        if args.resume:
            summary["resume_wall_s"] = elapsed
            summary["reused_arms"] = reused
        else:
            summary["campaign_wall_s"] = elapsed
        summary["accepted_arms_wall_s"] = accepted_wall_s
        lab.save(run / "summary.json", summary)
        print(f"[FINAL] {run}/summary.json", flush=True)
        print_report(summary, run.name)
        return 0


if __name__ == "__main__":
    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, interrupt)
    raise SystemExit(main())
