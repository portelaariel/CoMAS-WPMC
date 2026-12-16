"""Read the selected model list or verify access to a local Ollama API."""

import argparse
import json
import re
from urllib.request import ProxyHandler, build_opener

from modes import REQUIRED_MODELS


def validate_endpoint(url):
    match = re.fullmatch(r"http://127\.0\.0\.1:([0-9]{1,5})", url)
    if match is None or not 1 <= int(match[1]) <= 65535:
        raise ValueError("Use an Ollama URL like http://127.0.0.1:11434 or the local SSH tunnel port.")


def ollama_inventory(url, *, opener=None):
    validate_endpoint(url)
    opener = opener or build_opener(ProxyHandler({}))

    def fetch(path):
        with opener.open(url + path, timeout=5) as response:
            return json.load(response)

    try:
        installed = {
            item["name"]: item for item in fetch("/api/tags")["models"]
            if item.get("digest")
        }
        version = fetch("/api/version")["version"]
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise RuntimeError(f"Cannot read the Ollama API at {url}: {exc}") from exc
    missing = [model for model in REQUIRED_MODELS if model not in installed]
    if missing:
        raise ValueError(f"Missing Ollama models: {', '.join(missing)}. "
                         "Run bash scripts/pull_models.sh on the Ollama host.")
    return version, installed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("models", "check"))
    parser.add_argument("--ollama-url", default="http://127.0.0.1:11434")
    args = parser.parse_args()
    if args.action == "models":
        print(*REQUIRED_MODELS, sep="\n")
        return 0
    try:
        version, installed = ollama_inventory(args.ollama_url)
    except (RuntimeError, ValueError) as exc:
        parser.exit(2, f"{exc}\n")
    print(f"Ollama {version} | {len(REQUIRED_MODELS)} models verified")
    for name in REQUIRED_MODELS:
        print(f"  {name} | {installed[name]['digest']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
