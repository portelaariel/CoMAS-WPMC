"""Run CoMAS with synthetic observations from the benchmark."""
import json
from pathlib import Path
import threading
import time

import flow_predictor_cnsm as rt
from scenarios import SCENARIO_LABELS
from topology_spec import PATHS, flow, ip, switch, voters

RUN = Path("/trial")
VETO_WINDOWS = set()

def no_actuation(_target):
    raise RuntimeError("Unexpected actuation request in shadow mode")


def inject_case(plan):
    hosts = tuple(plan["hosts"])
    if hosts not in PATHS:
        raise RuntimeError(f"Host pair outside the scenario: {hosts}")
    relevant = voters(hosts)
    if rt.CONTROLLER_ID not in relevant:
        return
    index = relevant.index(rt.CONTROLLER_ID)
    source = index == 0
    key = flow(hosts)
    origin_ip, dest_ip = map(ip, hosts)
    at_ns = plan["observation_ns"][index]
    time.sleep(max(0, (at_ns - time.time_ns()) / 1e9))
    local = len(relevant) == 1
    high = plan["spikes"][index]
    dpid = switch(hosts[index])
    meta = {"type": "flow", "dpid": dpid, "nw_src": origin_ip, "nw_dst": dest_ip}
    state = rt.SeriesState(f"shadow:{dpid}:{key}", meta, rt.engine.offline_model)
    counter = 0
    for tick, increment in enumerate((0, 250_000, 250_000, 250_000, 12_000_000 if high else 250_000)):
        counter += increment
        anomaly = state.ingest(counter, at_ns / 1e9 - 8 + tick * 2)
    if high and (not anomaly or anomaly["kind"] != "THROUGHPUT_SPIKE"):
        raise RuntimeError("Holt did not classify the synthetic spike")
    if not high and anomaly:
        raise RuntimeError("Holt flagged an anomaly in the synthetic control")
    model, reliability = rt.engine.collaboration._model_identity()
    if plan["veto"] and (local or not source):
        VETO_WINDOWS.add((key, plan["window_id"]))
    evidence = {
        "flow": key, "src_ip": origin_ip, "dst_ip": dest_ip,
        "window_id": plan["window_id"], "ts_ns": at_ns, "model_id": model,
        "model_reliability": reliability,
        "observed_bps": anomaly["observed_bps"] if high else 1_000_000,
        "predicted_bps": anomaly["predicted_bps"] if high else 1_000_000,
        "z_score": anomaly["z_score"] if high else 0.0,
        "threshold": anomaly.get("threshold", rt.Z_THRESHOLD) if high else rt.Z_THRESHOLD,
        "persistence_windows": 3 if high else 1,
    }
    if not rt.engine.agentic.submit_evidence(evidence):
        raise RuntimeError(f"Evidence rejected: {SCENARIO_LABELS[plan['name']]}")
    print(f"[HOLT] {SCENARIO_LABELS[plan['name']]} {rt.CONTROLLER_ID} z={evidence['z_score']}", flush=True)


def inject():
    seen = set()
    while True:
        for path in sorted(RUN.glob("scenario-*.json")):
            if path not in seen:
                inject_case(json.loads(path.read_text()))
                seen.add(path)
        time.sleep(.05)


if __name__ == "__main__":
    if not (rt.engine.agentic and rt.engine.collaboration and rt.engine.offline_model
            and rt._etcd and rt.AGENTIC_MODE == "shadow" and rt.DRY_RUN
            and not rt.AUTO_MITIGATE and not rt.AGENTIC_LIVE_ACTUATION):
        raise RuntimeError("Incomplete runtime or configuration incompatible with shadow mode")
    rt.engine.mitigator.maybe_mitigate = no_actuation
    agent = rt.engine.agentic.agent
    build_proposal = agent.build_proposal

    def with_test_policy(evidence, **kwargs):
        if (evidence["flow"], evidence["window_id"]) in VETO_WINDOWS:
            kwargs["veto_reason"] = "Synthetic scenario policy veto"
        return build_proposal(evidence, **kwargs)

    agent.build_proposal = with_test_policy
    rt.collector.start()
    threading.Thread(target=inject, daemon=True).start()
    rt.app.run(host="0.0.0.0", port=6060, threaded=True, use_reloader=False)
