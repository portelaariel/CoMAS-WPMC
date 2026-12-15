"""Start only resources owned by this CoMAS lab and retain its fresh evidence."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import time
import urllib.request

from docker_networks import choose_subnets, inventory
from topology_spec import DOMAINS


HERE = Path(__file__).resolve().parent
REPO = HERE.parent
MODELS = {}
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))

def command(*args):
    return subprocess.check_output(args, text=True, timeout=35).strip()


def require(value, message):
    if not value:
        raise RuntimeError(message)


def save(path, body):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(body, indent=2, ensure_ascii=False) + "\n")
    tmp.rename(path)


def fetch(url):
    with OPENER.open(url, timeout=2) as response:
        return json.load(response)


def ready(predicate, seconds, reason):
    until = time.monotonic() + seconds
    error = None
    while time.monotonic() < until:
        try:
            value = predicate()
            if value:
                return value
        except (OSError, ValueError) as exc:
            error = exc
        time.sleep(.3)
    raise RuntimeError(f"{reason} ({error or 'no result'})")


class Lab:
    def __init__(self, run, mode, actor):
        self.run, self.mode, self.actor = run, mode, actor
        self.net = "wpmc-" + secrets.token_hex(5)
        self.port_label = "comas.demo.mininet=" + self.net
        self.containers = {}
        self.network_id = None

    def start(self, role, image, env, *args, options=()):
        name = f"{self.net}-{role}"
        docker = ["docker", "create", "--pull", "never", "--network", self.net, "--name", name,
                  "--label", self.port_label, "--cap-drop", "ALL", "--security-opt",
                  "no-new-privileges", "--pids-limit", "128", "--memory", "384m",
                  "--log-opt", "max-size=16m", *options]
        for key, value in env.items():
            docker.extend(("-e", f"{key}={value}"))
        container = command(*docker, MODELS[image], *args)
        self.containers[name] = container
        command("docker", "start", container)
        ip = command("docker", "inspect", "--format",
                     "{{(index .NetworkSettings.Networks " + json.dumps(self.net) + ").IPAddress}}",
                     container)
        require(ip, f"{name} has no address on the laboratory network")
        return ip

    def setup(self):
        subnet = choose_subnets(inventory(), 1, prefix=27)[0]
        self.network_id = command("docker", "network", "create", "--internal", "--subnet", subnet,
                                  "--label", self.port_label, self.net)
        names = [f"{self.net}-etcd{i}" for i in range(1, 4)]
        endpoints = ",".join(f"http://{name}:2379" for name in names)
        peers = ",".join(f"{name}=http://{name}:2380" for name in names)
        for i, name in enumerate(names, 1):
            self.start(f"etcd{i}", "etcd", {}, "--name", name, "--data-dir", "/data",
                       "--listen-client-urls", "http://0.0.0.0:2379",
                       "--advertise-client-urls", f"http://{name}:2379",
                       "--listen-peer-urls", "http://0.0.0.0:2380",
                       "--initial-advertise-peer-urls", f"http://{name}:2380",
                       "--initial-cluster", peers, "--initial-cluster-token", self.net,
                       options=("--read-only", "--tmpfs", "/data:rw,noexec,nosuid,size=192m",
                                "--entrypoint", "/usr/local/bin/etcd"))
        command("docker", "exec", self.containers[names[0]], "/usr/local/bin/etcdctl",
                "--endpoints", endpoints, "--command-timeout=20s", "endpoint", "health")
        ryu_ips, predictor_ips, blocker_ips = [], [], []
        for i, cid in enumerate(DOMAINS):
            block = f"{self.net}-blocker{i}"
            ryu = f"{self.net}-ryu{i}"
            switch = f"{self.net}-switch{i}"
            # Start the controller before any host joins. The dependent services
            # need only the DNS aliases when packets begin to arrive.
            ryu_ips.append(self.start(f"ryu{i}", "ryu", {
                "SIMPLESWITCH_URL": f"http://{switch}:8090/packetin",
                "FLOWBLOCKER_URL": f"http://{block}:7070/flowblocker/domain_table",
                "FB_PEER_ID": block, "CONTROLLER_ID": cid,
            }))
            self.start(f"switch{i}", "switch", {"RYU_BASE_URL": f"http://{ryu}:8080"})
            blocker_ips.append(self.start(f"blocker{i}", "blocker", {
                "RYU_BASE_URL": f"http://{ryu}:8080", "ETCD_ENDPOINTS": endpoints,
                "CONTROLLER_ID": cid, "HARD_TIMEOUT": "8",
            }))
            predictor_ips.append(self.start(f"predictor{i}", "predictor", {
                "PYTHONPATH": "/source", "CONTROLLER_ID": cid,
                "ETCD_ENDPOINTS": endpoints, "RYU_BASE_URL": f"http://{ryu}:8080",
                "FLOWBLOCKER_URL": f"http://{block}:7070", "COLLABORATION_ENABLED": "true", "COLLAB_EXPECTED_DOMAINS": "4",
                "AGENTIC_ENABLED": "true", "AGENTIC_MODE": self.mode, "DRY_RUN": "true",
                "BENCHMARK_ACTOR": self.actor,
                "AUTO_MITIGATE": "false", "AGENTIC_LIVE_ACTUATION": "false",
                "EXPORT_ENABLED": "false", "QOS_TELEMETRY_ENABLED": "false",
                "OFFLINE_MODEL_PATH": "/source/models/cic2019-drddos-udp-holt.json",
                "OFFLINE_MODEL_REQUIRED": "true", "ONLINE_MODEL_ADAPTATION": "false",
            }, "-Bu", "/demo/predictor_worker.py", options=(
                "--read-only", "--entrypoint", "python3",
                "--mount", f"type=bind,src={REPO},dst=/source,readonly",
                "--mount", f"type=bind,src={HERE},dst=/demo,readonly",
                "--mount", f"type=bind,src={self.run},dst=/trial,readonly",
                "--user", f"{os.getuid()}:{os.getgid()}"
            )))
        for ip in ryu_ips:
            ready(lambda: isinstance(fetch(f"http://{ip}:8080/stats/switches"), list),
                  18, f"Ryu {ip} unavailable")
        for ip in blocker_ips:
            ready(lambda: isinstance(fetch(f"http://{ip}:7070/flowblocker/domain_table"), dict),
                  15, f"FlowBlocker {ip} unavailable")
        for ip in predictor_ips:
            ready(lambda: fetch(f"http://{ip}:6060/predictor/agent")["mode"] == self.mode,
                  18, f"Agent {ip} unavailable")
        for number, ip in enumerate(ryu_ips):
            require(not fetch(f"http://{ip}:8080/stats/switches"),
                    f"Ryu {number} received a switch from outside the run")
        print("[SERVICES] 3 ETCD members, 4 Ryu, 4 SimpleSwitch, 4 FlowBlockers, 4 CoMAS", flush=True)
        return dict(ryu_ips=ryu_ips, predictor_ips=predictor_ips, blocker_ips=blocker_ips,
                    prefix="wm" + secrets.token_hex(2), mode=self.mode, actor=self.actor)

    def close(self):
        failures = []
        for name, container in reversed(list(self.containers.items())):
            try:
                logs = subprocess.run(["docker", "logs", container], capture_output=True, timeout=8)
                (self.run / f"{name}.log").write_bytes(logs.stdout + logs.stderr)
            except (OSError, subprocess.SubprocessError) as exc:
                failures.append(f"{name} logs: {exc}")
            try:
                subprocess.run(["docker", "rm", "-f", container], check=True,
                               stdout=subprocess.DEVNULL, timeout=12)
            except (OSError, subprocess.SubprocessError) as exc:
                failures.append(f"{name} removal: {exc}")
        if self.network_id:
            try:
                command("docker", "network", "rm", self.network_id)
            except (OSError, subprocess.SubprocessError) as exc:
                failures.append(f"{self.net} removal: {exc}")
        require(not failures, "Cleanup failures: " + " | ".join(failures))
