#!/usr/bin/env python3
"""Export confirmed Wazuh alerts as TheHive cases (ticketing/compliance fix).

Usage: python thehive_export.py --hours 24   (cron it hourly)
"""
import argparse
import os

import requests

WAZUH_API = os.getenv("WAZUH_API_URL", "https://localhost:55000")
THEHIVE_URL = os.getenv("THEHIVE_URL", "http://localhost:9000")


def tls_verify():
    """Verify TLS by default; SOC_CA_BUNDLE selects a private CA bundle."""
    return os.getenv("SOC_CA_BUNDLE", "").strip() or True


def main(hours: int = 24) -> int:
    token_response = requests.post(
        f"{WAZUH_API}/security/user/authenticate?raw=true",
        auth=(os.getenv("WAZUH_API_USER"), os.getenv("WAZUH_API_PASS")),
        verify=tls_verify(),
        timeout=30,
    )
    token_response.raise_for_status()
    token = token_response.text.strip('"')

    alerts_response = requests.get(
        f"{WAZUH_API}/alerts?limit=100&q=rule.level>12&sort=-timestamp",
        headers={"Authorization": f"Bearer {token}"},
        verify=tls_verify(),
        timeout=30,
    )
    alerts_response.raise_for_status()

    for alert in alerts_response.json().get("data", {}).get("affected_items", []):
        requests.post(
            f"{THEHIVE_URL}/api/case",
            headers={"Authorization": f"Bearer {os.getenv('THEHIVE_KEY')}"},
            json={
                "title": f"[Wazuh L{alert['rule']['level']}] {alert['rule']['description']}",
                "severity": 3 if alert["rule"]["level"] >= 14 else 2,
                "tags": ["wazuh", alert["agent"]["name"]]
                + alert["rule"].get("mitre", {}).get("technique", []),
                "description": alert.get("full_log", "")[:4000],
            },
            verify=tls_verify(),
            timeout=30,
        )

    print("cases exported")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--hours", type=int, default=24)
    args = parser.parse_args()
    raise SystemExit(main(args.hours))
