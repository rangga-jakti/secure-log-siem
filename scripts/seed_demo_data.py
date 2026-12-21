"""
Simulates realistic traffic, normal background noise PLUS a brute-force
burst, a port scan, and a suspicious-process event, against a running
instance of the API. This is what a reviewer / HR person runs to see the
whole system light up with alerts in under a minute.

Usage:
    INGEST_API_KEY=... python scripts/seed_demo_data.py [--base-url http://localhost:8000]
"""
import argparse
import os
import sys
import random
import time

import httpx

# A realistic background population: two dozen normal hosts. With only a
# handful of normal sources the anomaly scan has no meaningful baseline
# and flags ordinary hosts as outliers, which is exactly the false
# positive this seed used to produce.
NORMAL_IPS = [f"192.168.1.{host}" for host in range(10, 34)]
NORMAL_USERNAMES = ["alice", "bob", "carol", "dave", "erin", "svc_account"]
ATTACKER_IP = "203.0.113.55"
SCANNER_IP = "198.51.100.23"


def send(client: httpx.Client, api_key: str, event: dict):
    resp = client.post("/ingest", headers={"x-api-key": api_key}, json=event)
    resp.raise_for_status()
    return resp.json()


def main(base_url: str, api_key: str):
    # Seeded so the demo produces the same traffic, and the same alerts,
    # on every run. A demo whose numbers change between runs is not proof
    # of anything.
    random.seed(42)
    with httpx.Client(base_url=base_url, timeout=10) as client:
        print(f"Checking API health at {base_url} ...")
        client.get("/health").raise_for_status()

        print("Sending normal background traffic ...")
        # Batched like a real log shipper would send it, which also keeps
        # the seed comfortably under the per-minute ingest rate limit.
        normal_events = [
            {
                "source": "host-normal",
                "event_type": random.choice(
                    ["login_success", "file_access", "connection_attempt"]
                ),
                "source_ip": random.choice(NORMAL_IPS),
                "destination_port": random.choice([443, 80, 22]),
                "username": random.choice(NORMAL_USERNAMES),
                "message": "routine activity",
                # Unique agent event id, so genuinely repeated routine
                # events are not swallowed by ingest deduplication.
                "raw_payload": {"event_id": f"seed-normal-{i}"},
            }
            for i in range(240)
        ]
        for start in range(0, len(normal_events), 60):
            send(client, api_key, normal_events[start:start + 60])

        print("Simulating brute-force login attack from", ATTACKER_IP, "...")
        # Repeat alerts from the same source and rule are suppressed
        # inside the suppression window, so only the first qualifying
        # request reports an alert and later ones report zero. Sum
        # across the whole scenario: printing only the final request
        # would read as if detection had failed.
        alerts_total = 0
        for i in range(8):
            result = send(client, api_key, {
                "source": "auth-server",
                "event_type": "login_failed",
                "source_ip": ATTACKER_IP,
                "username": f"admin{i}",
                "message": "invalid credentials",
            })
            alerts_total += result["alerts_triggered"]
        print("  -> alerts triggered (total for this scenario):", alerts_total)

        print("Simulating port scan from", SCANNER_IP, "...")
        alerts_total = 0
        for port in [21, 22, 23, 25, 80, 110, 143, 443, 3306, 3389, 8080]:
            result = send(client, api_key, {
                "source": "edge-firewall",
                "event_type": "connection_attempt",
                "source_ip": SCANNER_IP,
                "destination_port": port,
                "message": f"SYN to port {port}",
            })
            alerts_total += result["alerts_triggered"]
        print("  -> alerts triggered (total for this scenario):", alerts_total)

        print("Simulating suspicious process execution ...")
        result = send(client, api_key, {
            "source": "workstation-07",
            "event_type": "process_start",
            "source_ip": "192.168.1.44",
            "username": "jdoe",
            "message": "cmd.exe spawned mimikatz.exe with args -privesc",
        })
        print("  -> alerts triggered (total for this scenario):",
              result["alerts_triggered"])

        print("\nDone. Log in and check GET /alerts to see everything that fired.")
        print("Try the anomaly scan too: POST /alerts/scan-anomalies (admin token required).")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://localhost:8000")
    parser.add_argument(
        "--api-key",
        default=os.environ.get("INGEST_API_KEY"),
        help="Ingest API key (defaults to the INGEST_API_KEY environment variable)",
    )
    args = parser.parse_args()
    if not args.api_key:
        sys.exit("Set INGEST_API_KEY in your environment or pass --api-key")
    main(args.base_url, args.api_key)
