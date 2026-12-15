"""Paired scenarios and expected outcomes defined before each run."""
from dataclasses import dataclass

from authority import PROVENANCE


@dataclass(frozen=True)
class Case:
    name: str
    hosts: tuple
    spikes: tuple
    status: str
    should_drop: bool
    veto: bool = False
    window_offset: int = 0
    offset_s: float = 2.0

    def independent(self, window, flow):
        return {"id": "I01", "status": self.status, "provenance": PROVENANCE,
                "flow": flow, "window_id": window + self.window_offset}


BLOCKS = (
    (
        Case("corroborated-spike-across-four-domains", (9, 15), (True, True), "VERIFIED_ABUSE", True),
        Case("benign-spike-on-same-switch", (9, 10), (True,), "VERIFIED_BENIGN", False, offset_s=0),
        Case("policy-veto-with-abuse-evidence", (12, 16), (True, True), "VERIFIED_ABUSE", False, veto=True),
        Case("normal-traffic", (5, 11), (False, False), "VERIFIED_BENIGN", False, offset_s=.5),
    ),
    (
        Case("corroborated-one-sided-spike", (15, 13), (False, True), "VERIFIED_ABUSE", True),
        Case("corroborated-spike-within-domain", (1, 10), (True,), "VERIFIED_ABUSE", True, offset_s=0),
        Case("benign-spike-across-domains", (11, 9), (True, True), "VERIFIED_BENIGN", False, offset_s=.5),
        Case("spike-with-stale-corroboration", (9, 13), (True, False), "VERIFIED_ABUSE", False, window_offset=-1, offset_s=3.5),
    ),
)

SCENARIO_LABELS = {
    'corroborated-spike-across-four-domains': 'Corroborated spike across four domains',
    'benign-spike-on-same-switch': 'Benign spike on the same switch',
    'policy-veto-with-abuse-evidence': 'Policy veto with abuse evidence',
    'normal-traffic': 'Normal traffic',
    'corroborated-one-sided-spike': 'Corroborated one-sided spike',
    'corroborated-spike-within-domain': 'Corroborated spike within one domain',
    'benign-spike-across-domains': 'Benign spike across domains',
    'spike-with-stale-corroboration': 'Spike with stale corroboration',
}
