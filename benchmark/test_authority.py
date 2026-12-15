import copy
import unittest

from domain_agent import DomainAgent
from authority import NS, PROVENANCE, authorize, prepare_packet
from topology_spec import domain, flow, ip, voters

STAMP = 30 * NS


def prepare(hosts=(9, 15), *, status="VERIFIED_ABUSE", veto=False,
            window=5, evidence_window=5, evidence_flow=None):
    src, dst = map(domain, hosts)
    electorate = voters(hosts)
    roles = ("LOCAL",) if len(electorate) == 1 else ("SOURCE", "DESTINATION")
    proposals = []
    for index, (cid, role) in enumerate(zip(electorate, roles)):
        proposals.append(DomainAgent(cid).build_proposal({
            "flow": flow(hosts), "src_ip": ip(hosts[0]), "dst_ip": ip(hosts[1]),
            "window_id": window, "ts_ns": STAMP + index, "model_id": "holt:fixture",
            "model_reliability": 0.92, "z_score": 12.12 if index == 0 else 0,
            "threshold": 5, "predicted_bps": 1_000_000,
            "observed_bps": 48_000_000 if index == 0 else 1_000_000,
            "persistence_windows": 3,
        }, role=role, relevant_domains=list(electorate), source_cid=src,
            destination_cid=dst, created_ns=STAMP + index + 10,
            veto_reason="veto experimental" if veto and index == len(roles) - 1 else None))
    independent = {"id": "I01", "flow": evidence_flow or flow(hosts), "window_id": evidence_window,
                   "status": status, "provenance": PROVENANCE}
    return prepare_packet(hosts, window, proposals, independent, STAMP + 20)


def verdict(packet, action="MITIGATE", ids=("I01", "P01")):
    return {"request_id": packet["request_id"], "action": action, "basis_id": ids[0], "holt_id": ids[1]}


class AuthorityTests(unittest.TestCase):
    def test_mitigate_without_agent_quorum(self):
        packet = prepare()
        self.assertEqual([row["proposal"] for row in packet["proposals"]], ["MITIGATE", "NORMAL"])
        self.assertTrue(authorize(packet, verdict(packet), STAMP + 30)["authorized"])

    def test_llm_controls_valid_case(self):
        packet = prepare()
        for action in ("NO_MITIGATION", "ABSTAIN"):
            self.assertEqual(authorize(packet, verdict(packet, action), STAMP + 30)["code"], "LLM_" + action)

    def test_local_proposal_does_not_override_llm(self):
        packet = prepare(hosts=(9, 10))
        self.assertEqual(packet["proposals"][0]["proposal"], "MITIGATE")
        self.assertFalse(authorize(packet, verdict(packet, "NO_MITIGATION"), STAMP + 30)["authorized"])

    def test_veto_even_if_model_requests_mitigation(self):
        packet = prepare(veto=True)
        self.assertEqual(authorize(packet, verdict(packet), STAMP + 30)["code"], "POLICY_VETO")

    def test_requires_current_directional_corroboration(self):
        for packet in (prepare(status="UNAVAILABLE"), prepare(status="CONFLICTING"),
                       prepare(evidence_window=4), prepare(evidence_flow="10.0.0.15->10.0.0.9")):
            self.assertEqual(authorize(packet, verdict(packet), STAMP + 30)["code"], "NO_CURRENT_CORROBORATION")

    def test_requires_correlated_and_valid_references(self):
        packet = prepare()
        for ids in (("P01", "NONE"), ("I01", "NONE"), ("I01", "P02")):
            self.assertEqual(authorize(packet, verdict(packet, ids=ids), STAMP + 30)["code"], "INSUFFICIENT_REFERENCES")
        for ids in (("P03", "NONE"), ("I01", "I01")):
            self.assertEqual(authorize(packet, verdict(packet, ids=ids), STAMP + 30)["code"], "INVALID_VERDICT")

    def test_expiry_bad_verdict_and_mismatched_packet(self):
        packet = prepare()
        self.assertEqual(authorize(packet, verdict(packet), packet["expires_ns"])["code"], "EXPIRED")
        self.assertEqual(authorize(packet, None, STAMP + 30)["code"], "INVALID_VERDICT")
        bad = {**verdict(packet), "request_id": "other"}
        self.assertEqual(authorize(packet, bad, STAMP + 30)["code"], "INVALID_VERDICT")
        changed = copy.deepcopy(packet)
        changed["independent"]["status"] = "VERIFIED_BENIGN"
        self.assertEqual(authorize(changed, verdict(packet), STAMP + 30)["code"], "PACKET_MISMATCH")

    def test_duplicate_or_wrong_provenance(self):
        packet = prepare()
        with self.assertRaises(ValueError):
            prepare_packet(packet["hosts"], packet["window_id"], packet["proposals"][:1] * 2,
                           packet["independent"], STAMP + 30)
        with self.assertRaises(ValueError):
            prepare_packet(packet["hosts"], packet["window_id"], packet["proposals"],
                           {**packet["independent"], "provenance": "UNTRUSTED"}, STAMP + 30)


if __name__ == "__main__":
    unittest.main()
