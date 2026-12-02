#!/usr/bin/env python3

import json
import socket
import subprocess
import time
from datetime import datetime, timezone

import requests

COLLECTOR_URL = "http://100.83.213.74:5000/ingest"
HOSTNAME = socket.gethostname()

session = requests.Session()


def convert_timestamp(raw_timestamp):
    """Convert journal microseconds since epoch to ISO-8601."""
    if not raw_timestamp:
        return datetime.now(timezone.utc).isoformat()

    try:
        seconds = int(raw_timestamp) / 1_000_000
        return datetime.fromtimestamp(
            seconds, timezone.utc
        ).isoformat()
    except (ValueError, TypeError, OSError):
        return datetime.now(timezone.utc).isoformat()


def ship_event(entry):
    identifier = (
        entry.get("SYSLOG_IDENTIFIER")
        or entry.get("_SYSTEMD_UNIT")
        or "systemd-journal"
    )

    event = {
        "hostname": HOSTNAME,
        "source_type": "host",
        "event_type": "Ubuntu-SystemLog",
        "event_id": identifier,
        "timestamp": convert_timestamp(
            entry.get("__REALTIME_TIMESTAMP")
        ),
        "detail": {
            "message": entry.get("MESSAGE", ""),
            "priority": entry.get("PRIORITY"),
            "identifier": identifier,
            "unit": entry.get("_SYSTEMD_UNIT"),
            "pid": entry.get("_PID"),
            "transport": entry.get("_TRANSPORT"),
        },
    }

    # Retry transient connection failures without losing the entry.
    while True:
        try:
            response = session.post(
                COLLECTOR_URL,
                json=event,
                timeout=5,
            )

            if response.status_code in (200, 201, 202):
                print(
                    f"[SENT] {identifier}: "
                    f"{str(event['detail']['message'])[:100]}"
                )
                return

            print(
                f"[ERROR] HTTP {response.status_code}: "
                f"{response.text[:300]}"
            )
            time.sleep(5)

        except requests.RequestException as exc:
            print(f"[RETRY] Collector unavailable: {exc}")
            time.sleep(5)


def main():
    print("=" * 55)
    print("ESMS Ubuntu System Log Shipper")
    print("=" * 55)
    print(f"[+] Host      : {HOSTNAME}")
    print(f"[+] Collector : {COLLECTOR_URL}")
    print("[+] Source    : systemd journal")
    print("[+] Waiting for new system logs...")

    # -n 0 means start at the current end of the journal.
    # -f follows new entries; -o json preserves journal fields.
    command = [
        "journalctl",
        "--follow",
        "--lines=0",
        "--output=json",
        "--no-pager",
    ]

    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=None,
        text=True,
        bufsize=1,
    )

    try:
        for line in process.stdout:
            try:
                entry = json.loads(line)
                ship_event(entry)
            except json.JSONDecodeError:
                print("[WARN] Skipping invalid journal JSON")

    except KeyboardInterrupt:
        print("\n[+] Stopping log shipper...")
    finally:
        process.terminate()
        process.wait()


if __name__ == "__main__":
    main()
ubuntu@ubuntu:~/blue-team-project-2$ 
