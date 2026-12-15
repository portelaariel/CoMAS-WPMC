"""Register a mitigation claim in the laboratory ETCD."""
import json
import os
import sys
import time
from urllib.parse import urlsplit

import etcd3

from agent_authority import claim_agentic_mitigation
from policy import authorize_for


def main():
    if (os.environ.get("AGENTIC_MODE"), os.environ.get("DRY_RUN"),
        os.environ.get("AUTO_MITIGATE"), os.environ.get("AGENTIC_LIVE_ACTUATION")) != (
            "shadow", "true", "false", "false"):
        raise RuntimeError("The claim requires agents in shadow mode and actuation by the laboratory orchestrator")
    packet, verdict = json.load(sys.stdin)
    cid = os.environ["CONTROLLER_ID"]
    endpoint = urlsplit(os.environ["ETCD_ENDPOINTS"].split(",")[0])
    authorization = authorize_for(os.environ["BENCHMARK_ACTOR"], packet, verdict, time.time_ns())
    if not authorization["authorized"]:
        print(json.dumps({"won": False, "degraded": False, "reason": authorization["code"]}))
        return
    client = etcd3.client(host=endpoint.hostname, port=endpoint.port, timeout=1.5)
    try:
        result = claim_agentic_mitigation(
            client, authorization, coordinator=cid, now_ns_value=time.time_ns(), ttl_s=12,
        )
        result["completed_ns"] = time.time_ns()
        print(json.dumps(result))
    finally:
        client.close()


if __name__ == "__main__":
    main()
