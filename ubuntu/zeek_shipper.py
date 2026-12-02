#!/usr/bin/env python3

import os
import time
import requests

# ============================================================
# CONFIGURATION
# ============================================================

ZEEK_LOG = "/home/ubuntu/blue-team-project-2/zeek/live/conn.log"

API_URL = "http://100.83.213.74:5000/ingest"

HOSTNAME = "ubuntu-zeek"

POLL_INTERVAL = 0.5


# ============================================================
# HELPERS
# ============================================================

def convert_value(value):
    """
    Convert common Zeek values into useful Python types.
    Zeek uses '-' when a field is unavailable.
    """

    if value == "-":
        return None

    # Integer
    try:
        if value.isdigit():
            return int(value)
    except AttributeError:
        pass

    # Float
    try:
        return float(value)
    except (ValueError, TypeError):
        pass

    return value


def parse_header(line):
    """
    Extract field names from Zeek's #fields header.

    Example:

    #fields ts uid id.orig_h id.orig_p ...

    becomes:

    ['ts', 'uid', 'id.orig_h', 'id.orig_p', ...]
    """

    fields = line.rstrip("\n").split("\t")

    if fields and fields[0] == "#fields":
        return fields[1:]

    return None


def parse_connection(fields, values):
    """
    Convert one Zeek conn.log line into a dictionary.
    """

    data = {}

    for field, value in zip(fields, values):
        data[field] = convert_value(value)

    return data


def build_event(connection):
    """
    Convert a Zeek connection record into the common
    ESMS event format.
    """

    return {
        "hostname": HOSTNAME,
        "source_type": "network",
        "event_type": "Zeek-Connection",

        "timestamp": connection.get("ts"),

        "detail": connection
    }


def send_event(event):
    """
    Send one event to the Flask collector.
    """

    try:

        response = requests.post(
            API_URL,
            json=event,
            timeout=5
        )

        if response.status_code == 201:

            result = response.json()

            detail = event["detail"]

            source_ip = detail.get("id.orig_h", "?")
            source_port = detail.get("id.orig_p", "?")

            destination_ip = detail.get("id.resp_h", "?")
            destination_port = detail.get("id.resp_p", "?")

            state = detail.get("conn_state", "?")

            print(
                f"[+] Sent: "
                f"{source_ip}:{source_port} -> "
                f"{destination_ip}:{destination_port} | "
                f"{state} | "
                f"event_id={result.get('event_id')} | "
                f"alerts={result.get('alerts_generated', 0)}"
            )

            return True

        else:

            print(
                f"[!] Flask returned HTTP {response.status_code}: "
                f"{response.text}"
            )

            return False

    except requests.RequestException as error:

        print(
            f"[!] Failed to send event to Flask: {error}"
        )

        return False


# ============================================================
# MAIN SHIPPER
# ============================================================

def ship_events():

    print("=" * 60)
    print("ESMS Zeek Shipper")
    print("=" * 60)

    print(f"[+] Zeek log : {ZEEK_LOG}")
    print(f"[+] Collector : {API_URL}")
    print(f"[+] Hostname : {HOSTNAME}")
    print()

    if not os.path.exists(ZEEK_LOG):

        print(
            f"[!] Zeek log does not exist:\n"
            f"    {ZEEK_LOG}"
        )

        return

    # --------------------------------------------------------
    # Open the log
    # --------------------------------------------------------

    logfile = open(
        ZEEK_LOG,
        "r",
        encoding="utf-8",
        errors="replace"
    )

    # --------------------------------------------------------
    # IMPORTANT:
    #
    # Start at the END of the existing log.
    #
    # This prevents the previous Nmap scan from being
    # replayed into Flask.
    # --------------------------------------------------------

    logfile.seek(0, os.SEEK_END)

    print("[+] Starting from end of conn.log")
    print("[+] Waiting for new Zeek events...")
    print()

    field_names = None

    # --------------------------------------------------------
    # Read the existing header information.
    #
    # Since we started at EOF, we need to discover the
    # #fields header separately.
    # --------------------------------------------------------

    with open(
        ZEEK_LOG,
        "r",
        encoding="utf-8",
        errors="replace"
    ) as header_file:

        for line in header_file:

            if line.startswith("#fields"):

                field_names = parse_header(line)

                break

    if not field_names:

        print("[!] Could not find Zeek #fields header.")

        logfile.close()

        return

    print(
        f"[+] Detected {len(field_names)} Zeek fields."
    )

    # --------------------------------------------------------
    # Main loop
    # --------------------------------------------------------

    while True:

        line = logfile.readline()

        # ----------------------------------------------------
        # No new data yet
        # ----------------------------------------------------

        if not line:

            time.sleep(POLL_INTERVAL)

            # -----------------------------------------------
            # Check whether Zeek recreated/rotated the file.
            # -----------------------------------------------

            try:

                current_inode = os.stat(
                    ZEEK_LOG
                ).st_ino

                opened_inode = os.fstat(
                    logfile.fileno()
                ).st_ino

                if current_inode != opened_inode:

                    print(
                        "[*] Zeek log changed. "
                        "Reopening..."
                    )

                    logfile.close()

                    logfile = open(
                        ZEEK_LOG,
                        "r",
                        encoding="utf-8",
                        errors="replace"
                    )

                    logfile.seek(0, os.SEEK_END)

                    # Refresh field names

                    with open(
                        ZEEK_LOG,
                        "r",
                        encoding="utf-8",
                        errors="replace"
                    ) as header_file:

                        for header_line in header_file:

                            if header_line.startswith("#fields"):

                                field_names = parse_header(
                                    header_line
                                )

                                break

            except FileNotFoundError:

                time.sleep(POLL_INTERVAL)

            continue

        # ----------------------------------------------------
        # Ignore Zeek metadata/comments
        # ----------------------------------------------------

        if line.startswith("#"):

            # If Zeek somehow writes a new #fields header,
            # update our field mapping.

            if line.startswith("#fields"):

                new_fields = parse_header(line)

                if new_fields:

                    field_names = new_fields

            continue

        # ----------------------------------------------------
        # Parse the Zeek record
        # ----------------------------------------------------

        line = line.rstrip("\n")

        values = line.split("\t")

        if len(values) != len(field_names):

            print(
                "[!] Field count mismatch: "
                f"expected {len(field_names)}, "
                f"received {len(values)}"
            )

            continue

        # ----------------------------------------------------
        # Convert Zeek record into dictionary
        # ----------------------------------------------------

        connection = parse_connection(
            field_names,
            values
        )

        # ----------------------------------------------------
        # Build common ESMS event
        # ----------------------------------------------------

        event = build_event(
            connection
        )

        # ----------------------------------------------------
        # Send to Flask
        # ----------------------------------------------------

        success = send_event(event)

        if not success:

            print(
                "[!] Event was not accepted."
            )


# ============================================================
# ENTRY POINT
# ============================================================

if __name__ == "__main__":

    try:

        ship_events()

    except KeyboardInterrupt:

        print()
        print("[*] Zeek shipper stopped.")

    except Exception as error:

        print()
        print(f"[!] Fatal error: {error}")
