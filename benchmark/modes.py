"""Decision modes and model variants for the two documented WPMC profiles."""

import os

GEMMA_VARIANTS = {
    "reference": ("gemma4:12b-mlx", "Gemma 4 12B MLX"),
    "portable": ("gemma4:12b-it-q4_K_M", "Gemma 4 12B GGUF"),
}
PROFILE = os.environ.get("WPMC_PROFILE", "reference")
if PROFILE not in GEMMA_VARIANTS:
    raise SystemExit("WPMC_PROFILE must be reference or portable.")

GEMMA_MODEL, GEMMA_LABEL = GEMMA_VARIANTS[PROFILE]
EXPLAINER_MODEL = "gpt-oss:20b"
MODELS = {
    "llm_4b": "qwen3.5:4b",
    "llm_9b": "qwen3.5:9b",
    "ministral_3b": "ministral-3:3b",
    "ministral_8b": "ministral-3:8b",
    "gemma4_12b": GEMMA_MODEL,
    "gpt_oss_20b": "gpt-oss:20b",
}
REQUIRED_MODELS = tuple(dict.fromkeys((*MODELS.values(), EXPLAINER_MODEL)))
AGENT_ACTOR = "agents"
ACTORS = (AGENT_ACTOR, *MODELS)
ORDERS = (ACTORS, ACTORS[::-1])
