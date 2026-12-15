#!/usr/bin/env python3
"""Reusable guardrails for agent authority.

This module does not call FlowBlocker. It transforms a deliberative decision into a verifiable authorization and, separately, provides an atomic claim in ETCD. The runtime only connects the result to the data plane in canary ``authority-live`` after repeating additional checks.
"""

import json
import math
from typing import Any, Dict, Iterable, Optional

from agent_protocol import agent_flow_hash


# Compatibility with proposals generated before the cumulative sum of TTL. When adding a
# float duration to epoch_ns, Python could round up to hundreds of nanoseconds. The
# tolerance only applies to the declared duration; the actual age of the observation
# remains limited without any margin.
PROPOSAL_TTL_ROUNDING_TOLERANCE_NS = 1024


def _deny(code: str, reason: str, *, flow: Optional[str] = None) -> Dict[str, Any]:
    return {
        "authorized": False,
        "code": code,
        "reason": reason,
        "flow": flow,
    }


def evaluate_agentic_authority(
    decision: Dict[str, Any], *, now_ns_value: int,
    expected_flow: Optional[str] = None,
    expected_window_ids: Optional[Iterable[int]] = None,
    max_proposal_age_ns: int = 12_000_000_000,
) -> Dict[str, Any]:
    """Re-validates a decision before any future action.

    Deliberation and authorization are distinct boundaries. Even a payload marked as AGREED must prove quorum, topology, model, episode, and temporal validity. This prevents a forged or stale state from traversing the mitigation path in authoritative mode.
    """
    if not isinstance(decision, dict):
        return _deny("decision_missing", "agent decision absent")
    flow = decision.get("flow")
    if not isinstance(flow, str) or "->" not in flow:
        return _deny("invalid_flow", "decision without canonical flow")
    if expected_flow is not None and flow != expected_flow:
        return _deny("flow_mismatch", "decision belongs to another flow", flow=flow)
    state = decision.get("decision")
    if state != "AGREED":
        return _deny(
            "decision_not_agreed",
            f"state {state or 'missing'} does not authorize mitigation",
            flow=flow,
        )
    event_id = decision.get("event_id")
    if not isinstance(event_id, str) or not event_id:
        return _deny(
            "event_identity_missing", "AGREED without auditable identity",
            flow=flow,
        )

    source = str(decision.get("source_cid") or "")
    destination = str(decision.get("destination_cid") or "")
    if not source or not destination:
        return _deny("topology_unknown", "source or destination without domain", flow=flow)
    expected_relevant = sorted({source, destination})
    relevant = sorted({str(value) for value in decision.get("relevant_domains", [])})
    if relevant != expected_relevant:
        return _deny(
            "topology_mismatch", "relevant domains diverge from topology",
            flow=flow,
        )

    try:
        required_votes = int(decision.get("required_votes"))
    except (TypeError, ValueError):
        return _deny("invalid_quorum", "quorum absent or invalid", flow=flow)
    votes = sorted({str(value) for value in decision.get("mitigate_votes", [])})
    if required_votes < 1 or required_votes > len(relevant):
        return _deny("invalid_quorum", "quorum out of bounds", flow=flow)
    if len(votes) < required_votes or not set(votes).issubset(relevant):
        return _deny("quorum_not_reached", "insufficient MITIGATE votes", flow=flow)

    windows = sorted({int(value) for value in decision.get("window_ids", [])})
    if not windows:
        return _deny("episode_missing", "decision without observation window", flow=flow)
    if expected_window_ids is not None:
        expected_windows = {int(value) for value in expected_window_ids}
        if not expected_windows.intersection(windows):
            return _deny(
                "episode_mismatch", "decision belongs to another episode", flow=flow
            )

    proposals = decision.get("proposals")
    if not isinstance(proposals, list):
        return _deny("proposals_missing", "decision without auditable proposals", flow=flow)
    by_cid: Dict[str, Dict[str, Any]] = {}
    for proposal in proposals:
        if not isinstance(proposal, dict):
            return _deny("invalid_proposal", "proposal is not object", flow=flow)
        cid = str(proposal.get("cid") or "")
        if cid in by_cid:
            return _deny(
                "duplicate_domain", f"more than one proposal for {cid}", flow=flow
            )
        by_cid[cid] = proposal
    if not set(relevant).issubset(by_cid):
        return _deny(
            "missing_relevant_proposal", "not all domains reported",
            flow=flow,
        )

    model_ids = set()
    expirations = []
    for cid in relevant:
        proposal = by_cid[cid]
        if proposal.get("flow") != flow:
            return _deny("proposal_flow_mismatch", "proposal from another flow", flow=flow)
        if (proposal.get("source_cid") != source
                or proposal.get("destination_cid") != destination):
            return _deny(
                "proposal_topology_mismatch", "proposals diverge from the topology",
                flow=flow,
            )
        if sorted(proposal.get("relevant_domains", [])) != relevant:
            return _deny(
                "proposal_topology_mismatch", "proposal has divergent domains",
                flow=flow,
            )
        expected_role = (
            "LOCAL" if source == destination == cid
            else "SOURCE" if source == cid
            else "DESTINATION" if destination == cid
            else "OBSERVER"
        )
        if proposal.get("role") != expected_role:
            return _deny(
                "proposal_role_mismatch", "role does not correspond to topology",
                flow=flow,
            )
        try:
            proposal_window = int(proposal.get("window_id"))
            observation_ns = int(proposal.get("observation_ns"))
            created_ns = int(proposal.get("created_ns"))
            expires_ns = int(proposal.get("expires_ns"))
        except (TypeError, ValueError):
            return _deny("invalid_proposal_time", "window or TTL invalid", flow=flow)
        if proposal_window not in windows:
            return _deny(
                "proposal_episode_mismatch", "proposal outside decided episode",
                flow=flow,
            )
        if not (0 < observation_ns <= created_ns <= int(now_ns_value)):
            return _deny(
                "invalid_proposal_time", "temporal order of proposal is invalid",
                flow=flow,
            )
        if expires_ns <= created_ns:
            return _deny("invalid_proposal_time", "TTL of proposal is invalid", flow=flow)
        if expires_ns <= int(now_ns_value):
            return _deny("proposal_expired", "expired proposal", flow=flow)
        if int(now_ns_value) - observation_ns > int(max_proposal_age_ns):
            return _deny(
                "proposal_stale", "observation age exceeds limit", flow=flow
            )
        if (expires_ns - created_ns
                > int(max_proposal_age_ns) + PROPOSAL_TTL_ROUNDING_TOLERANCE_NS):
            return _deny(
                "proposal_ttl_exceeds_limit",
                "TTL declared exceeds limit",
                flow=flow,
            )
        expirations.append(expires_ns)
        model_id = proposal.get("model_id")
        if not isinstance(model_id, str) or not model_id:
            return _deny("model_missing", "proposal without model identity", flow=flow)
        model_ids.add(model_id)
        if cid in votes and proposal.get("proposal") != "MITIGATE":
            return _deny(
                "vote_payload_mismatch", "vote does not correspond to proposal",
                flow=flow,
            )
        if proposal.get("proposal") in {"VETO", "NORMAL"}:
            return _deny(
                "blocking_proposal", "veto or normal classification present",
                flow=flow,
            )
    if len(model_ids) != 1:
        return _deny("model_mismatch", "agents use different models", flow=flow)

    return {
        "authorized": True,
        "code": "authorized",
        "reason": "AGREED valid and fresh",
        "flow": flow,
        "source_cid": source,
        "destination_cid": destination,
        "relevant_domains": relevant,
        "mitigate_votes": votes,
        "required_votes": required_votes,
        "window_ids": windows,
        "model_id": next(iter(model_ids)),
        "expires_ns": min(expirations),
        "decision_event_id": event_id,
    }


def claim_agentic_mitigation(
    etcd: Any, authorization: Dict[str, Any], *, coordinator: str,
    now_ns_value: int, ttl_s: float = 60.0,
) -> Dict[str, Any]:
    """Disputes an agent's own claim; failures never degrade to action."""
    if not authorization.get("authorized"):
        return {
            "won": False,
            "degraded": False,
            "coordinator": None,
            "reason": "unauthorized decision",
        }
    flow = authorization["flow"]
    if int(authorization.get("expires_ns", 0)) <= int(now_ns_value):
        return {
            "won": False,
            "degraded": False,
            "coordinator": None,
            "reason": "authorization expired before claim",
        }
    if coordinator not in authorization.get("relevant_domains", []):
        return {
            "won": False,
            "degraded": False,
            "coordinator": None,
            "reason": "coordinator does not belong to relevant domains",
        }
    key = f"flowpredictor/agent-mitigation-claim/{agent_flow_hash(flow)}"
    ttl = max(1, int(math.ceil(float(ttl_s))))
    payload = {
        "flow": flow,
        "coordinator": coordinator,
        "claimed_ns": int(now_ns_value),
        "decision_event_id": authorization.get("decision_event_id"),
        "window_ids": list(authorization.get("window_ids", [])),
    }
    try:
        lease = etcd.lease(ttl)
        won, _responses = etcd.transaction(
            compare=[etcd.transactions.version(key) == 0],
            success=[etcd.transactions.put(
                key, json.dumps(payload, sort_keys=True), lease.id
            )],
            failure=[],
        )
        if won:
            owner = payload
        else:
            raw, _metadata = etcd.get(key)
            owner = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
        claimed_ns = int(owner.get("claimed_ns", now_ns_value))
        return {
            "won": bool(won),
            "degraded": False,
            "coordinator": owner.get("coordinator", "unknown"),
            "claimed_ns": claimed_ns,
            "expires_ns": claimed_ns + ttl * 1_000_000_000,
            "key": key,
            "reason": "claim adquirido" if won else "claim belonging to another agent",
        }
    except Exception as exc:
        return {
            "won": False,
            "degraded": True,
            "coordinator": None,
            "key": key,
            "reason": f"ETCD unavailable: {exc}",
        }
