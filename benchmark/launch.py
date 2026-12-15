"""Run the WPMC benchmark using the image IDs built for this installation."""

import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import runner

args = sys.argv[1:]
if not any(flag in args for flag in ("--plan", "--help", "-h")):
    if not all(os.environ.get(name) for name in ("WPMC_TRIAL_PATH", "WPMC_IMAGE_MANIFEST")):
        raise SystemExit("Start a benchmark with bash scripts/run_wpmc.sh, or use --plan.")
    runner.PARENT = Path(os.environ["WPMC_TRIAL_PATH"])
    runner.COMMIT = os.environ.get("WPMC_COMMIT") or None
    runner.lab.MODELS.update(json.loads(Path(os.environ["WPMC_IMAGE_MANIFEST"]).read_text()))
raise SystemExit(runner.main())
