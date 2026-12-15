"""Select unused private subnets for the WPMC Docker network."""
import ipaddress
import json
import subprocess


def command(args):
    return subprocess.check_output(args, text=True, timeout=45).strip()


def inventory():
    ids = command(["docker", "network", "ls", "-q"]).splitlines()
    networks = json.loads(command(["docker", "network", "inspect", *ids]))
    routes = json.loads(command(["ip", "-4", "-j", "route", "show", "table", "all"]))
    addresses = json.loads(command(["ip", "-4", "-j", "address", "show"]))
    return {
        "networks": [
            {
                "id": row["Id"],
                "name": row["Name"],
                "driver": row["Driver"],
                "internal": row["Internal"],
                "labels": row.get("Labels") or {},
                "subnets": [
                    entry["Subnet"] for entry in row["IPAM"].get("Config") or []
                    if entry.get("Subnet")
                ],
                "attachments": len(row.get("Containers") or {}),
            }
            for row in networks
        ],
        "routes": [row["dst"] for row in routes if row.get("dst") not in (None, "default", "0.0.0.0/0")],
        "interface_subnets": [
            f'{entry["local"]}/{entry["prefixlen"]}'
            for row in addresses for entry in row.get("addr_info", []) if entry["family"] == "inet"
        ],
    }


def used_subnets(current):
    networks = [subnet for row in current["networks"] for subnet in row["subnets"]]
    return [
        ipaddress.IPv4Network(subnet, strict=False)
        for subnet in networks + current["routes"] + current["interface_subnets"]
        if ":" not in subnet
    ]


def choose_subnets(current, count, *, prefix=28):
    allocated = used_subnets(current)
    pool = ipaddress.IPv4Network("172.16.0.0/16")
    preferred = ipaddress.IPv4Network("172.16.240.0/24")
    choices = list(preferred.subnets(new_prefix=prefix))
    choices.extend(subnet for subnet in pool.subnets(new_prefix=prefix) if not subnet.subnet_of(preferred))
    available = [subnet for subnet in choices if not any(subnet.overlaps(other) for other in allocated)]
    if len(available) < count:
        raise RuntimeError(f"Need {count} distinct /{prefix} networks; found {len(available)} in {pool}")
    return [str(subnet) for subnet in available[:count]]
