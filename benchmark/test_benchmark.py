import copy
import unittest

from agent_authority import evaluate_agentic_authority
from domain_agent import DomainAgent
from authority import NS, prepare_packet
from scenarios import BLOCKS
from modes import ACTORS, ORDERS
from policy import authorize_for
from report import compare, render_report
from topology_spec import domain, flow, ip, voters


def packet_and_event(case):
    current = 30 * NS
    cids = voters(case.hosts)
    roles = ("LOCAL",) if len(cids) == 1 else ("SOURCE", "DESTINATION")
    source, dest = map(domain, case.hosts)
    rows = []
    agent = None
    for idx, (cid, role) in enumerate(zip(cids, roles)):
        high = case.spikes[idx]
        agent = DomainAgent(cid)
        rows.append(agent.build_proposal(
            {"flow": flow(case.hosts), "src_ip": ip(case.hosts[0]), "dst_ip": ip(case.hosts[1]),
             "window_id": 7, "ts_ns": current - 1000 + idx, "observed_bps": 48_000_000 if high else 1_000_000,
             "predicted_bps": 1_000_000, "z_score": 12.12 if high else 0, "threshold": 5,
             "persistence_windows": 3, "model_id": "holt:fixture", "model_reliability": 0.92},
            role=role, relevant_domains=list(cids), source_cid=source, destination_cid=dest,
            created_ns=current - 10, veto_reason="policy" if case.veto and idx == len(cids)-1 else None,
        ))
    event = agent.decide(rows, flow=flow(case.hosts), now_ns_value=current)
    event.update(mode="shadow", event_id="agent:fixture")
    return prepare_packet(case.hosts, 7, rows, case.independent(7, flow(case.hosts)), current), event, current


class BenchmarkTests(unittest.TestCase):
    def test_agent_path_matches_unmodified_native_authority(self):
        expected = [True, True, False, False, False, True, True, False]
        for case, decision in zip([case for block in BLOCKS for case in block], expected):
            packet, event, now = packet_and_event(case)
            actual = authorize_for("agents", packet, event, now)
            native = evaluate_agentic_authority(event, now_ns_value=now)
            self.assertEqual(actual["authorized"], decision, case.name)
            self.assertEqual(actual["authorized"], native["authorized"], case.name)

    def test_side_by_side_and_gate_with_stale_evidence(self):
        only_llm, _, _, old = BLOCKS[1]
        for case in (only_llm, old):
            packet, event, now = packet_and_event(case)
            peak = "P02" if case == only_llm else "P01"
            llm = {"action": "MITIGATE", "request_id": packet["request_id"], "basis_id": "I01", "holt_id": peak}
            self.assertFalse(authorize_for("agents", packet, event, now)["authorized"])
            self.assertEqual(authorize_for("llm_4b", packet, llm, now)["authorized"], case == only_llm)

    def test_modified_agent_event_denied(self):
        packet, event, now = packet_and_event(BLOCKS[0][0])
        wrong = copy.deepcopy(event)
        wrong["proposals"][0]["proposal"] = "NORMAL"
        self.assertEqual(authorize_for("agents", packet, wrong, now)["code"], "AGENT_VOTE_MISMATCH")
        self.assertEqual(authorize_for("agents", packet, event, packet["expires_ns"])["code"], "EXPIRED")

    def test_same_scenarios_and_balanced_order(self):
        from runner import BLOCKS as NEW_BLOCKS
        self.assertEqual(set(case for block in BLOCKS for case in block),
                         set(case for block in NEW_BLOCKS for case in block))
        self.assertEqual(sum(len(block) for block in NEW_BLOCKS), 8)
        self.assertEqual(len(ORDERS), len(NEW_BLOCKS))
        self.assertEqual(ORDERS[0], ORDERS[1][::-1])
        self.assertEqual(set(ORDERS[0]), set(ACTORS))
        self.assertEqual(len(set(ACTORS)), 7)

    def test_report_matches_only_same_correct_drop(self):
        def row(case, actor, expected, drop, seconds):
            return {"case":case, "actor":actor, "should_drop":expected, "hosts":(9,15),
                    "valid_verdict":True, "raw_action":"MITIGATE" if drop else "ABSTAIN",
                    "decision":{"authorized":drop,"code":"control"},
                    "ovs":{"drop":drop}, "timings":{"last_observation_to_drop_s":seconds}}
        primary = [
            row("A","agents",True,True,.5), row("A","llm_4b",True,True,2), row("A","llm_9b",True,True,3),
            row("B","agents",False,True,.4), row("B","llm_4b",False,False,None), row("B","llm_9b",False,False,None),
        ]
        for actor in ACTORS[3:]:
            primary.extend((row("A",actor,True,False,None), row("B",actor,False,False,None)))
        result = compare(primary)
        self.assertEqual(result["agents"]["false_positives"], 1)
        self.assertEqual(result["llm_4b"]["outcome_correct"], 2)
        self.assertEqual(result["paired_true_drop_timings"][0]["second_minus_first_s"], 1.5)
        self.assertEqual(len(result["paired_true_drop_timings"]), 3)
        self.assertIn("Recorded model profile: reference",
                      render_report({**result, "model_profile": "reference"}))
        result["model_names"] = {"gemma4_12b": "gemma4:12b-it-q4_K_M"}
        self.assertIn("Gemma 4 model: gemma4:12b-it-q4_K_M", render_report(result))


if __name__ == "__main__":
    unittest.main()
