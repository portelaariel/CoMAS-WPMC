"""Select the native agent policy or the laboratory LLM policy."""
from agent_authority import evaluate_agentic_authority
from authority import authorize, prepare_packet
from topology_spec import voters
from modes import AGENT_ACTOR, MODELS


def authorize_for(actor, packet, verdict, now_ns):
    if actor in MODELS:
        return authorize(packet, verdict, now_ns)
    if actor != AGENT_ACTOR:
        raise ValueError(f"Unknown decision mode: {actor}")

    def deny(code):
        return {"authorized": False, "code": code, "source": "AGENTS"}

    if packet["expires_ns"] <= now_ns:
        return deny("EXPIRED")
    try:
        fresh = prepare_packet(packet["hosts"], packet["window_id"], packet["proposals"],
                               packet["independent"], now_ns)
    except (TypeError, ValueError, KeyError):
        return deny("INVALID_EVIDENCE")
    if fresh != packet or not isinstance(verdict, dict):
        return deny("INVALID_AGENT_EVENT")
    if (verdict.get("mode") != "shadow" or verdict.get("flow") != packet["flow"]
            or verdict.get("window_ids") != [packet["window_id"]]
            or verdict.get("required_votes") != len(voters(packet["hosts"]))
            or not isinstance(verdict.get("event_id"), str)
            or type(verdict.get("evaluated_ns")) is not int
            or not isinstance(verdict.get("proposals"), list)
            or not max(row["observation_ns"] for row in fresh["proposals"])
            <= verdict.get("evaluated_ns", 0) <= now_ns):
        return deny("INVALID_AGENT_EVENT")
    try:
        original_votes = {(row["cid"], row["proposal"]) for row in verdict["proposals"]}
    except (KeyError, TypeError):
        return deny("INVALID_AGENT_EVENT")
    if original_votes != {(row["cid"], row["proposal"]) for row in fresh["proposals"]}:
        return deny("AGENT_VOTE_MISMATCH")
    candidate = {**verdict, "proposals": fresh["proposals"]}
    result = evaluate_agentic_authority(
        candidate, now_ns_value=now_ns, expected_flow=packet["flow"],
        expected_window_ids=[packet["window_id"]],
    )
    result["source"] = "AGENTS"
    if result["authorized"]:
        result["expires_ns"] = min(result["expires_ns"], packet["expires_ns"])
    return result
