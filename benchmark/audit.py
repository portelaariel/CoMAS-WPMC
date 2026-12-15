"""Audit the freshly recorded WPMC trials and explain them via Ollama."""

import argparse
from collections import defaultdict
import json
from pathlib import Path
import sys
from textwrap import fill

ROOT = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT.parent), str(ROOT)]

from ollama_client import OllamaAuditClient, OllamaAuditError
from modes import ACTORS, EXPLAINER_MODEL, MODELS
from policy import authorize_for
from preflight import validate_endpoint
from report import compare
from topology_spec import label

SCHEMA = {
    "type": "object",
    "properties": {"summary": {"type": "string"}},
    "required": ["summary"],
    "additionalProperties": False,
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def collect(run):
    protocol_path = run / "protocol.json"
    protocol = json.loads(protocol_path.read_bytes()) if protocol_path.is_file() else {}
    model_names = {actor: model["name"] for actor, model in protocol.get("models", {}).items()}
    scenarios = defaultdict(dict)
    original = []
    for path in sorted(run.glob("block-*/trial-*.json")):
        row = json.loads(path.read_bytes())
        case, actor = row["case"], row["actor"]
        require(actor in ACTORS and actor not in scenarios[case], f"Duplicate or unknown actor: {path}")
        response, packet, gate = row["response"], row["packet"], row["decision"]
        replay = authorize_for(actor, packet, response["verdict"], row["gate_checked_ns"])
        require(gate == replay, f"Policy replay mismatch: {path}")

        ovs, installation = row["ovs"], row["installation"]
        require(row["hosts"] == ovs["hosts"] == packet["hosts"], f"Host mismatch: {path}")
        drop = ovs["drop"]
        require(drop == installation["sent"], f"OVS and FlowBlocker disagree: {path}")
        confirmed = (ovs["first_positive"]["rule"]["packets"] > 0
                     if drop else ovs["remained_reachable"])
        require(confirmed, f"No OVS evidence: {path}")
        if drop:
            winners = {claim["candidate"] for claim in row["claims"] if claim["won"]}
            require(gate["authorized"] and winners == {installation["executor"]},
                    f"DROP without a unique authorized executor: {path}")
            expected_delay = (ovs["first_positive"]["end_ns"]
                              - max(p["observation_ns"] for p in packet["proposals"])) / 1e9
            require(expected_delay == row["timings"]["last_observation_to_drop_s"],
                    f"DROP time mismatch: {path}")
        independent = packet["independent"]
        scenarios[case][actor] = {
            "source": path.relative_to(run).as_posix(),
            "mode": model_names.get(actor, MODELS.get(actor, "Domain agents")),
            "flow": label(row["hosts"]).replace("→", "->"),
            "expected": "DROP" if row["should_drop"] else "PASS",
            "recommendation": row["raw_action"] or "NO VERDICT",
            "valid_verdict": row["valid_verdict"],
            "gate": gate["code"],
            "authorized": gate["authorized"],
            "ovs": "DROP" if drop else "PASS",
            "drop_delay_s": row["timings"].get("last_observation_to_drop_s"),
            "lab_evidence": independent["status"],
            "current_window": independent["window_id"] == packet["window_id"],
            "votes": {p["cid"]: p["proposal"] for p in packet["proposals"]},
            "response_error": response.get("error"),
        }
        original.append(row)
    require(len(scenarios) == 8 and all(set(rows) == set(ACTORS) for rows in scenarios.values()),
            "Expected 56 completed trials across eight scenarios")
    saved = json.loads((run / "summary.json").read_bytes())
    require(all(saved[key] == value for key, value in compare(original).items()),
            "The trial records disagree with the benchmark summary")
    for rows in scenarios.values():
        require(len({(r["flow"], r["expected"]) for r in rows.values()}) == 1,
                "Flow or expected outcome changed across actors")
    return [[rows[actor] for actor in ACTORS] for rows in scenarios.values()]


def explain(client, rows):
    prompt = (
        "Write one or two short English sentences explaining the policy reasons in these "
        "verified laboratory records. Distinguish recommendations, permission, and measurements. "
        "Focus on exact policy reasons and disagreements, if any. The lab evidence is synthetic. "
        "If the model had NO VERDICT, distinguish that from an explicit recommendation to pass. "
        "Do not invent missing information or describe hidden model reasoning. "
        "The terminal prints measured results separately. Use plain English. A short sentence is enough. Return only the requested JSON.\n"
        + json.dumps(rows, ensure_ascii=True)
    )
    reply = client.explain(prompt, SCHEMA)
    summary = " ".join(reply["result"]["summary"].split())
    require(bool(summary) and len(summary.split()) <= 100 and summary.isprintable(),
            f"Explanation rejected: {len(summary.split())} words, printable={summary.isprintable()}")
    return reply, summary


def main(run, ollama_url, *, evidence_only=False, output=None):
    if not evidence_only:
        validate_endpoint(ollama_url)
    scenarios = collect(run)
    client = None if evidence_only else OllamaAuditClient(
        model=EXPLAINER_MODEL, base_url=ollama_url, keep_alive="5m", timeout_s=90,
    )
    print("CoMAS | POST-RUN AUDIT", flush=True)
    print(f"Run: {run.name} | Verified records: {sum(map(len, scenarios))}")
    if client is not None:
        print(f"Explainer: {client.model} | Model-written explanations require factual review.")
    print()
    explained = 0
    default_name = "evidence-audit.ndjson" if evidence_only else "explanation-audit.ndjson"
    with (output or run / default_name).open("x", encoding="utf-8") as evidence:
        for rows in scenarios:
            flow, expected = rows[0]["flow"], rows[0]["expected"]
            print(f"{flow} | expected {expected}", flush=True)
            for row in rows:
                outcome = row["ovs"]
                if row["drop_delay_s"] is not None:
                    outcome += f" {row['drop_delay_s']:.3f}s"
                print(f"  {row['mode']:<18} {row['recommendation']:<14} {row['gate']:<24} {outcome}")
            entry = {"flow": flow, "trials": rows}
            if client is not None:
                try:
                    reply, summary = explain(client, rows)
                except (OllamaAuditError, ValueError) as exc:
                    entry["explanation_error"] = str(exc)
                    print("  LLM explanation unavailable. Verified trial records were retained.")
                else:
                    entry["explanation"] = reply
                    explained += 1
                    print(fill(summary, width=76, initial_indent="  ", subsequent_indent="  "))
            print(flush=True)
            evidence.write(json.dumps(entry, ensure_ascii=True) + "\n")
            evidence.flush()
    if evidence_only:
        print(f"Evidence audit complete: {len(scenarios)} scenarios.")
        return 0
    print(f"Audit complete: {explained == len(scenarios)} | Explained flows: {explained}/{len(scenarios)}")
    return 0 if explained == len(scenarios) else 2


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("ollama_url", nargs="?", default="http://127.0.0.1:11434")
    parser.add_argument("--evidence-only", action="store_true")
    parser.add_argument("--output", type=Path, help="new NDJSON file for this audit")
    args = parser.parse_args()
    raise SystemExit(main(args.run, args.ollama_url,
                          evidence_only=args.evidence_only, output=args.output))
