"""Decision modes and Ollama model tags used by the WPMC benchmark."""

EXPLAINER_MODEL = "gpt-oss:20b"
MODELS = {
    "llm_4b": "qwen3.5:4b",
    "llm_9b": "qwen3.5:9b",
    "ministral_3b": "ministral-3:3b",
    "ministral_8b": "ministral-3:8b",
    "gemma4_12b": "gemma4:12b-it-q4_K_M",
    "gpt_oss_20b": "gpt-oss:20b",
}
REQUIRED_MODELS = tuple(dict.fromkeys((*MODELS.values(), EXPLAINER_MODEL)))
AGENT_ACTOR = "agents"
ACTORS = (AGENT_ACTOR, *MODELS)
ORDERS = (ACTORS, ACTORS[::-1])
