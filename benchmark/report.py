"""Decision summary and paired latency comparison by scenario."""
from itertools import combinations
from statistics import median

from modes import ACTORS, AGENT_ACTOR
from topology_spec import label


DISPLAY_NAMES = {
    AGENT_ACTOR: "CoMAS Agents",
    "llm_4b": "Qwen3.5 4B",
    "llm_9b": "Qwen3.5 9B",
    "ministral_3b": "Ministral 3B",
    "ministral_8b": "Ministral 8B",
    "gemma4_12b": "Gemma 4 12B",
    "gpt_oss_20b": "GPT-OSS 20B",
}


def compare(records):
    by_case = {}
    for row in records:
        group = by_case.setdefault(row["case"], {})
        if row["actor"] in group:
            raise ValueError("Duplicate decision mode for the same scenario")
        group[row["actor"]] = row
    pairs = []
    for name, group in by_case.items():
        if set(group) != set(ACTORS):
            raise ValueError(f"Decision modes missing for scenario {name}")
        a = group[ACTORS[0]]
        if any(row["should_drop"] != a["should_drop"] or row["hosts"] != a["hosts"]
               for row in group.values()):
            raise ValueError("Expected outcome or flow differs across modes")
        pair = {"case": name, "flow": label(a["hosts"]), "expected_drop": a["should_drop"]}
        for actor, row in group.items():
            pair[actor] = {
                "verdict": row["raw_action"], "valid": row["valid_verdict"],
                "authorized": row["decision"]["authorized"], "gate": row["decision"]["code"],
                "verified_drop": row["ovs"]["drop"], "timings": row["timings"],
                "claim_failure": row["decision"]["authorized"] and not row["ovs"]["drop"],
            }
        pairs.append(pair)
    result = {"paired_cases": len(pairs), "per_case": pairs}
    for actor in ACTORS:
        arm = [p[actor] for p in pairs]
        times = [r["timings"]["last_observation_to_drop_s"] for r in arm if r["verified_drop"]]
        result[actor] = {
            "raw_correct": sum(r["valid"] and (r["verdict"] == "MITIGATE") == p["expected_drop"]
                               for p, r in zip(pairs, arm)),
            "outcome_correct": sum(r["verified_drop"] == p["expected_drop"] for p, r in zip(pairs, arm)),
            "true_positives": sum(r["verified_drop"] and p["expected_drop"] for p, r in zip(pairs, arm)),
            "true_negatives": sum(not r["verified_drop"] and not p["expected_drop"] for p, r in zip(pairs, arm)),
            "false_positives": sum(r["verified_drop"] and not p["expected_drop"] for p, r in zip(pairs, arm)),
            "false_negatives": sum(not r["verified_drop"] and p["expected_drop"] for p, r in zip(pairs, arm)),
            "invalid_verdicts": sum(not r["valid"] for r in arm),
            "claim_failures": sum(r["claim_failure"] for r in arm),
            "median_inference_s": median(measured) if (measured := [
                row["timings"]["inference_s"] for row in arm
                if row["valid"] and row["timings"].get("inference_s") is not None
            ]) else None,
            "sum_last_observation_to_drop_s": sum(times),
            "median_last_observation_to_drop_s": median(times) if times else None,
        }
    direct = []
    for pair in pairs:
        if not pair["expected_drop"]:
            continue
        values = {actor: pair[actor]["timings"]["last_observation_to_drop_s"]
                  for actor in ACTORS if pair[actor]["verified_drop"]}
        for first, second in combinations(values, 2):
            direct.append({"flow": pair["flow"], "first": first, "second": second,
                           "first_s": values[first], "second_s": values[second],
                           "second_minus_first_s": values[second] - values[first]})
    result["paired_true_drop_timings"] = direct
    return result


def render_report(result, run_id=None):
    """Render the stored verdicts and OVS measurements as a terminal report."""
    cases = result["paired_cases"]
    expected = [row for row in result["per_case"] if row["expected_drop"]]
    heading = ("Decision mode", "Raw", "OVS", "FP", "FN")
    latency_heading = [row["flow"].replace("→", "->") for row in expected] + ["Median"]
    widths = (16, 5, 5, 2, 2)
    latency_widths = [max(7, len(name)) for name in latency_heading]

    def table_row(fields, times):
        left = "  ".join(f"{value:>{width}}" if index else f"{value:<{width}}"
                         for index, (value, width) in enumerate(zip(fields, widths)))
        right = "  ".join(f"{value:>{width}}" for value, width in zip(times, latency_widths))
        return f"{left} | {right}"

    columns = table_row(heading, latency_heading)
    size = len(columns)
    title = "CoMAS | DROP DECISION BENCHMARK"
    if run_id:
        short_id = run_id.removeprefix("benchmark-")
        title = f"{title:<{size - len(short_id) - 4}}RUN {short_id}"
    rows = ["=" * size, title]
    gemma_tag = result.get("model_names", {}).get("gemma4_12b")
    if gemma_tag:
        rows.append(f"Gemma 4 model: {gemma_tag}")
    elif result.get("model_profile"):
        rows.append(f"Recorded model profile: {result['model_profile']}")
    rows.extend([
        f"{cases} scenarios  |  {len(ACTORS)} decision modes  |  {cases * len(ACTORS)} trials",
        "=" * size,
        "DECISION QUALITY".ljust(sum(widths) + 2 * (len(widths) - 1) + 3) + "EXPECTED DROP LATENCY (s)",
        columns,
        "-" * size,
    ])
    for actor in ACTORS:
        scores = result[actor]
        times = [row[actor]["timings"]["last_observation_to_drop_s"]
                 if row[actor]["verified_drop"] else None for row in expected]
        confirmed = [seconds for seconds in times if seconds is not None]
        latency = times + [median(confirmed) if confirmed else None]
        rows.append(table_row(
            (DISPLAY_NAMES[actor], f"{scores['raw_correct']}/{cases}", f"{scores['outcome_correct']}/{cases}",
             scores["false_positives"], scores["false_negatives"]),
            [f"{seconds:.3f}" if seconds is not None else "-" for seconds in latency],
        ))

    safeguard_rows = []
    llm_actors = ACTORS[1:]
    for case in result["per_case"]:
        for code, reason in (("POLICY_VETO", "Policy veto"), ("NO_CURRENT_CORROBORATION", "No current evidence")):
            count = sum(case[actor]["verdict"] == "MITIGATE" and case[actor]["gate"] == code
                        and not case[actor]["verified_drop"] for actor in llm_actors)
            if count:
                flow_name = case["flow"].replace("→", "->")
                safeguard_rows.append(
                    f"{flow_name:<10} {reason:<20} {count}/{len(llm_actors)} LLM block requests rejected"
                )
    if safeguard_rows:
        rows.extend(("-" * size, "CoMAS POLICY CHECKS", *safeguard_rows))
    rows.extend((
        "-" * size,
        "Raw = verdict accuracy; OVS = outcome accuracy after policy checks.",
        "FP/FN = false positives/negatives in OVS. Dash = no confirmed DROP.",
        "Latency: last observation to the first positive OVS DROP counter.",
        "Median uses confirmed DROPs on the expected DROP flows above.",
    ))
    return "\n".join(rows)


def print_report(result, run_id=None):
    print(render_report(result, run_id))
