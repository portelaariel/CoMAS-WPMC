"""Eight-switch topology and all directional host pairs."""
from itertools import combinations, permutations
import re

DOMAINS = ("D1", "D2", "D3", "D4")
SWITCHES = tuple(range(1, 9))
HOSTS = tuple(range(1, 17))
PATHS = tuple(permutations(HOSTS, 2))
LINKS = tuple(zip(range(1, 4), range(2, 5))) + tuple((i, i + 4) for i in range(1, 5))
SWITCH_PAIRS = tuple((i, i) for i in SWITCHES) + tuple(combinations(SWITCHES, 2))


def switch(host):
    return (host + 1) // 2


def switch_domain(dpid):
    return DOMAINS[(dpid - 1) % len(DOMAINS)]


def domain(host):
    return switch_domain(switch(host))


def ip(host):
    return f"10.0.0.{host}"


def flow(hosts):
    return "->".join(ip(host) for host in hosts)


def label(hosts):
    return "→".join(f"h{host}" for host in hosts)


def voters(hosts):
    return tuple(dict.fromkeys(map(domain, hosts)))


def scope(hosts):
    if switch(hosts[0]) == switch(hosts[1]):
        return "same_switch"
    if len(voters(hosts)) == 1:
        return "same_domain"
    return "cross_domain"


def switch_route(hosts):
    first, last = map(switch, hosts)
    if first == last:
        return [first]
    ingress, egress = ((dpid - 1) % len(DOMAINS) + 1 for dpid in (first, last))
    step = 1 if ingress <= egress else -1
    trunk = list(range(ingress, egress + step, step))
    return ([first] if first != ingress else []) + trunk + ([last] if last != egress else [])


def domain_route(hosts):
    return list(dict.fromkeys(map(switch_domain, switch_route(hosts))))


def observation_for(text, hosts):
    source, dest = hosts
    other = next(host for host in HOSTS if host not in hosts)
    replacements = {1: source, 8: dest, 2: other}
    return re.sub(r"\b10\.0\.0\.([128])\b", lambda m: ip(replacements[int(m[1])]), text)
