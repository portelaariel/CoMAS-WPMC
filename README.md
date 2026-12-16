# CoMAS WPMC benchmark

CoMAS coordinates defensive mitigation decisions in an isolated Mininet testbed. This research artifact compares deterministic domain agents with six local LLMs over eight scenarios and seven decision modes, for 56 trials. It records the recommendation, the CoMAS authorization and the outcome observed at Open vSwitch (OVS).

The laboratory creates four emulated domains, eight OVS switches and 16 hosts. Test traffic is bounded TCP within the emulated topology. Anomaly readings, independent corroboration and veto inputs come from synthetic fixtures. The released Holt JSON contains the detector parameters and the calibration fields required at runtime.

## 1. Choose your setup

You need a **64-bit Linux lab host** with rootful Docker Engine and sudo access for Mininet. Use a dedicated host or a Linux VM. On macOS or Windows, run Mininet in a Linux VM or on a separate Linux machine. Ollama can run on that same Linux host or on a separate inference machine.

| Model profile | Gemma variant | How to use the results |
| --- | --- | --- |
| `reference` (default) | `gemma4:12b-mlx` | Uses the six model tags of the reference experiment. The original experiment used Linux ARM64 on a Raspberry Pi and Ollama on an Apple Silicon Mac. |
| `portable` | `gemma4:12b-it-q4_K_M` | Uses the same scenarios and model slots with a GGUF Gemma variant. Treat its results as a separate configuration, especially for accuracy and latency comparisons. |

This release sends the decision prompt in English and records the prompt, its language and its hash in `protocol.json`. Model responses can differ from earlier runs that used Portuguese.

The testbed runs up to 19 containers at a time, each with a 384 MiB memory limit. Plan host capacity for Mininet, Docker and the operating system as well. On the inference machine, allow about 50 GB of free storage for the model downloads and additional free memory for the largest loaded model and its context. Verify the actual memory and disk needs on your equipment. A slower inference machine can hit the decision deadline.

References: [Mininet installation](https://mininet.org/download/) · [Reference Gemma variant](https://ollama.com/library/gemma4:12b-mlx) · [Portable Gemma variant](https://ollama.com/library/gemma4:12b-it-q4_K_M).

## 2. Get the source and prepare the Linux host

On the repository page, choose **Code → HTTPS** and copy the clone URL. On the Linux lab host, install Git if needed and replace the example URL with the one you copied:

```bash
sudo apt-get update
sudo apt-get install -y git ca-certificates
git clone 'PASTE_THE_REPOSITORY_CLONE_URL_HERE' CoMAS-WPMC
cd CoMAS-WPMC
```

On Debian, Ubuntu or 64-bit Raspberry Pi OS, install the host packages:

```bash
bash scripts/install_linux_deps.sh
```

The installer adds Python, Mininet, OVS, iperf3 and the required host tools. It installs the distribution's Docker package if Docker is absent. If you already installed Docker Engine, it leaves that installation in place.

Verify Docker access with the account that will run the benchmark:

```bash
docker info
sudo ovs-vsctl show
```

If Docker reports a socket permission error, follow the [Docker post-installation guide](https://docs.docker.com/engine/install/linux-postinstall/) to configure access for your lab account, then sign out and back in. Membership in the Docker group grants root-level access to the host. For an alternate Engine installation, use the official [Debian](https://docs.docker.com/engine/install/debian/) or [Ubuntu](https://docs.docker.com/engine/install/ubuntu/) instructions. The benchmark accesses Linux Docker bridge addresses from Mininet, so use a local rootful Engine on the same Linux host.

## 3. Install Ollama and download the models

On the **inference machine**, install Ollama using the official [Linux](https://docs.ollama.com/linux), [macOS](https://docs.ollama.com/macos) or [Windows](https://docs.ollama.com/windows) instructions. Open the app or start the Ollama service. When there is no service already running, start `ollama serve` in a separate terminal.

On a machine with Bash and a copy of this repository, download all models for the chosen profile:

```bash
bash scripts/pull_models.sh reference
# For the GGUF variant, use:
# bash scripts/pull_models.sh portable
```

You can also run `ollama pull <model>` for each tag manually. Both profiles use `qwen3.5:4b`, `qwen3.5:9b`, `ministral-3:3b`, `ministral-3:8b`, and `gpt-oss:20b`. Add `gemma4:12b-mlx` for `reference` or `gemma4:12b-it-q4_K_M` for `portable`. GPT-OSS 20B also generates the post-run explanations.

Verify the service from the inference machine:

```bash
ollama list
curl -fsS http://127.0.0.1:11434/api/version
```

### If Ollama runs on a separate machine

From the machine running Ollama, open a connection to the Linux lab host. Replace `LAB_USER@LAB_HOST` with your login and keep this connection open:

```bash
ssh -o ExitOnForwardFailure=yes -o ServerAliveInterval=10 \
  -R 127.0.0.1:21143:127.0.0.1:11434 LAB_USER@LAB_HOST
```

Run the rest of the commands in that SSH terminal. From the lab host, check the tunnel and set the endpoint:

```bash
export WPMC_OLLAMA_URL=http://127.0.0.1:21143
curl -fsS "$WPMC_OLLAMA_URL/api/version"
```

If Ollama runs on the Linux lab host itself, use the default endpoint `http://127.0.0.1:11434`.

## 4. Check the installation and run the benchmark

On the Linux lab host, enter the cloned repository. Use the profile that matches the model downloads:

```bash
cd CoMAS-WPMC
export WPMC_PROFILE=reference
# Set WPMC_PROFILE=portable if you downloaded the GGUF profile.

PYTHONPATH=. python3 -B -m unittest discover -s benchmark -p 'test_*.py'
PYTHONPATH=. python3 -B benchmark/launch.py --plan
bash scripts/run_wpmc.sh --check
bash scripts/run_wpmc.sh
```

- The unit tests and `--plan` run without Docker or Ollama.
- `--check` verifies the local Docker Engine, OVS, sudo access and the exact model tags and digests. It does not build images or start trials.
- The full command builds four CoMAS service images, smoke-tests the predictor, starts fresh Mininet and ETCD resources, measures OVS outcomes and audits the new records. It uses a separate Docker network and fresh ETCD data for each arm. Existing experiment results remain outside the inputs.
- The predictor image includes the smoke test and its model with read permissions set at build time.
- A local commit is optional. For a Git checkout, the protocol records the current commit when available, whether the working tree has changes, and a SHA-256 fingerprint of modified source trees.
- To skip model-written prose after the run, use `bash scripts/run_wpmc.sh --evidence-only`. The six LLM decision modes and deterministic evidence audit still run.

On `aarch64`, the launcher defaults to the ETCD digest used in the study. On other Linux architectures it defaults to the published ETCD 3.5.16 tag. You can set `WPMC_ETCD_IMAGE` to a compatible image reference. The resolved image ID and the reference are recorded. See the [ETCD 3.5.16 release](https://github.com/etcd-io/etcd/releases/tag/v3.5.16).

## 5. Read the results

The terminal prints the path to a new directory under `results/run.*/`:

| Output | What it contains |
| --- | --- |
| `results.txt` | The English scorecard and audit in a single file for terminal presentation |
| `benchmark.txt` and `audit.txt` | The scorecard and audit in separate files |
| `benchmark.log` | Live benchmark output |
| `environment.json` and `images.json` | Linux architecture and kernel, local tool versions and Docker image IDs |
| `trials/benchmark-*/protocol.json` | Source commit and working tree state, model profile and digests, Ollama version, model decision prompt, prompt language, prompt hash and trial order |
| `trials/benchmark-*/summary.json` | Per-scenario outcomes, scores and timing |
| `trials/benchmark-*/block-*/trial-*.json` | Raw recommendation, policy verdict, OVS observation and timings for each trial |
| `trials/benchmark-*/explanation-audit.ndjson` | Verified trial records and generated explanations or per-flow explanation errors |
| `trials/benchmark-*/evidence-audit.ndjson` | Verified trial records when running with `--evidence-only` |

**Raw** scores the recommendation. **OVS** scores the actual data-plane outcome. A false positive is a confirmed DROP when the expected outcome was PASS. A false negative is a missing DROP when one was expected. Drop latency runs from the last observation to the first positive OVS counter on the matching rule. A dash means no DROP was confirmed for that trial. The median uses confirmed DROPs on cases where a DROP was expected.

For an article, report the exact commit, model profile, model digests, Ollama version, both machines' hardware, and Docker image IDs. A different Gemma variant, inference device or network can change model outputs and latency. Review model-written explanations against the trial records.

For runs with local changes, make the corresponding source revision available. The recorded `source_tree_sha256` identifies the local files used for the run.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Docker daemon or permission error | On the Linux lab host, run `docker info` as the lab user. Start the native rootful Engine or configure the lab user's socket access. Keep Mininet and Docker Engine on the same Linux host. |
| OVS database cannot be reached | Check `sudo systemctl status openvswitch-switch` and `sudo ovs-vsctl show`. On a dedicated host or VM, you can check the basic topology separately with `sudo mn --switch ovsbr --test pingall` as described by [Mininet](https://mininet.org/download/). |
| SSH remote forwarding or Ollama preflight fails | Check the API on the inference machine first. Then verify the tunnel is still connected and that the lab host can reach the forwarded loopback port. A remote port already in use requires a different forwarded port and matching endpoint. |
| Model is reported missing | Compare `ollama list` with `WPMC_PROFILE`. Pull the exact tags for that profile. Do not relabel a different model as the reference variant. |
| Docker reports an ETCD platform mismatch | Inspect the host architecture and select a compatible ETCD image. Record the override and image ID when reporting results. |
| A trial shows `NO VERDICT` | Read `response.error`, the Ollama finish reason, and `decision.code` in the corresponding trial record. Incomplete or expired responses do not authorize a DROP. |
| Some explanations are unavailable | The audit records per-flow errors. Keep the OVS measurements and repeat just the audit if needed, using the commands below. |
| A benchmark lock or old WPMC bridges are reported | Check for an active run or leftovers from an interrupted run before starting another. The launcher leaves unrelated containers, networks and volumes alone. |

To verify the evidence again without running Mininet or querying Ollama, replace `TRIAL_PATH` with the directory containing `summary.json` and use a new output filename:

```bash
TRIAL_PATH='results/run.EXAMPLE/trials/benchmark-EXAMPLE'
PYTHONPATH=. python3 -B benchmark/audit.py "$TRIAL_PATH" \
  --evidence-only --output "$TRIAL_PATH/evidence-recheck.ndjson"
```

To regenerate the English explanations, use the same command with the Ollama URL instead of `--evidence-only`:

```bash
PYTHONPATH=. python3 -B benchmark/audit.py "$TRIAL_PATH" \
  "${WPMC_OLLAMA_URL:-http://127.0.0.1:11434}" \
  --output "$TRIAL_PATH/explanation-recheck.ndjson"
```

## Verification status

The automated unit suite and plan can run without a lab. The reference setup has run the 56 trials using the earlier laboratory installation on Linux ARM64 with a separate Apple Silicon inference host. End-to-end verification of this standalone publication tree on Linux, including the portable profile, is pending. Record separate results for each profile and platform you test.

The repository keeps generated output out of Git.

## License

Copyright 2026 Ariel L. C. Portela. The original CoMAS software, benchmark scripts, and documentation in this repository are licensed under [Apache 2.0](LICENSE).

Bundled third-party code retains its original copyright and license notices. See [third-party source notices](vendor/NOTICES.md).

## Citation

Use [CITATION.cff](CITATION.cff) to cite the software and find the companion paper. Include the exact Git commit when reporting benchmark results.
