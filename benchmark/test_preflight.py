import io
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from urllib.error import URLError

from modes import REQUIRED_MODELS
from preflight import ollama_inventory, validate_endpoint


class FakeOllama:
    def __init__(self, models):
        self.models = models
        self.paths = []

    def open(self, url, timeout):
        self.paths.append(url)
        response = {"models": self.models} if url.endswith("/tags") else {"version": "test"}
        return io.BytesIO(json.dumps(response).encode())


class PreflightTests(unittest.TestCase):
    def test_profiles_download_different_gemma_variants(self):
        script = Path(__file__).with_name("preflight.py")
        for profile, gemma in (("reference", "gemma4:12b-mlx"),
                               ("portable", "gemma4:12b-it-q4_K_M")):
            env = {**os.environ, "WPMC_PROFILE": profile}
            result = subprocess.check_output(
                [sys.executable, "-B", str(script), "models"], env=env, text=True,
            ).splitlines()
            self.assertEqual(len(result), 6)
            self.assertEqual([name for name in result if name.startswith("gemma4:")], [gemma])
            self.assertIn("gpt-oss:20b", result)

    def test_endpoint_is_a_valid_loopback_origin(self):
        validate_endpoint("http://127.0.0.1:21143")
        for url in ("http://0.0.0.0:11434", "http://127.0.0.1:65536",
                    "http://127.0.0.1:11434/api", "http://127.0.0.1:0"):
            with self.subTest(url=url), self.assertRaises(ValueError):
                validate_endpoint(url)

    def test_inventory_requires_digests_for_every_model(self):
        rows = [{"name": name, "digest": "test-digest"} for name in REQUIRED_MODELS]
        opener = FakeOllama(rows)
        version, models = ollama_inventory("http://127.0.0.1:21143", opener=opener)
        self.assertEqual(version, "test")
        self.assertEqual(set(models), set(REQUIRED_MODELS))
        self.assertTrue(all(url.startswith("http://127.0.0.1:21143/") for url in opener.paths))
        rows[-1]["digest"] = ""
        with self.assertRaisesRegex(ValueError, "Missing Ollama models"):
            ollama_inventory("http://127.0.0.1:21143", opener=opener)

    def test_connection_failure_explains_the_endpoint(self):
        class OfflineOllama:
            def open(self, url, timeout):
                raise URLError("connection refused")

        with self.assertRaisesRegex(RuntimeError, "Ollama API at http://127.0.0.1:21143"):
            ollama_inventory("http://127.0.0.1:21143", opener=OfflineOllama())
