"""Structured, read-only Ollama calls for post-run English explanations."""

import json
from urllib.error import URLError
from urllib.request import ProxyHandler, Request, build_opener


class OllamaAuditError(RuntimeError):
    """Ollama did not return a valid explanation response."""


class OllamaAuditClient:
    def __init__(self, *, model, base_url, keep_alive, timeout_s):
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.keep_alive = keep_alive
        self.timeout_s = timeout_s
        self.opener = build_opener(ProxyHandler({}))

    def explain(self, prompt, schema):
        body = {
            "model": self.model, "stream": False, "think": False,
            "keep_alive": self.keep_alive, "format": schema,
            "options": {"temperature": 0.0, "seed": 42, "num_ctx": 4096, "num_predict": 600},
            "messages": [{"role": "user", "content": prompt}],
        }
        request = Request(self.base_url + "/api/chat", data=json.dumps(body).encode("utf-8"),
                          headers={"Content-Type": "application/json"})
        try:
            with self.opener.open(request, timeout=self.timeout_s) as response:
                reply = json.load(response)
            if reply.get("done") is not True or reply.get("done_reason") != "stop":
                raise ValueError(f"Incomplete explanation: {reply.get('done_reason')}")
            if reply.get("model") != self.model:
                raise ValueError("Ollama returned a different explanation model")
            result = json.loads(reply["message"]["content"])
            if not isinstance(result, dict) or set(result) != {"summary"} or not isinstance(result["summary"], str):
                raise ValueError("The explanation must be an object with a summary string")
        except (OSError, URLError, ValueError, KeyError, TypeError, AttributeError) as exc:
            raise OllamaAuditError(str(exc)) from exc
        return {"model": reply["model"], "result": result,
                "metrics": {key: reply.get(key) for key in ("total_duration", "prompt_eval_count", "eval_count")}}
