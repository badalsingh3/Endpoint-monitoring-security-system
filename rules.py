
import time
from collections import defaultdict, deque


# ============================================================
# PORT SCAN DETECTION CONFIGURATION
# ============================================================

PORT_SCAN_WINDOW = 10
PORT_SCAN_THRESHOLD = 15
ALERT_COOLDOWN = 30

# ============================================================
# POWERSHELL NETWORK DETECTION CONFIGURATION
# ============================================================

# Known Flask collector destination.
# Update these values if your collector's address or port changes.
TRUSTED_COLLECTOR_IP = "100.83.213.74"
TRUSTED_COLLECTOR_PORT = 5000

# ============================================================
# INTERNAL STATE
# ============================================================

scan_tracker = defaultdict(deque)
last_alert = {}


# ============================================================
# MAIN RULE ENGINE
# ============================================================

def evaluate_event(event):
    detections = []

    # Network-based Zeek detections
    if event.get("source_type") == "network":
        detections.extend(detect_port_scan(event))

    # Host-based Sysmon detections
    if event.get("source_type") == "host":
        detections.extend(detect_suspicious_process(event))
        detections.extend(detect_suspicious_network_process(event))

    return detections


# ============================================================
# NETWORK PORT SCAN DETECTION (ZEEK)
# ============================================================

def detect_port_scan(event):
    detail = event.get("detail", {})

    # Only process Zeek connection events
    if event.get("event_type") != "Zeek-Connection":
        return []

    source_ip = detail.get("id.orig_h")
    destination_ip = detail.get("id.resp_h")
    destination_port = detail.get("id.resp_p")

    if not source_ip or not destination_ip:
        return []

    if destination_port is None:
        return []

    try:
        destination_port = int(destination_port)
    except (ValueError, TypeError):
        return []

    # Use Zeek timestamp, or current time as fallback
    event_timestamp = event.get("timestamp")

    try:
        event_timestamp = float(event_timestamp)
    except (ValueError, TypeError):
        event_timestamp = time.time()

    tracking_key = (source_ip, destination_ip)
    connections = scan_tracker[tracking_key]

    connections.append((event_timestamp, destination_port))

    # Remove connections outside the detection window
    cutoff = event_timestamp - PORT_SCAN_WINDOW

    while connections and connections[0][0] < cutoff:
        connections.popleft()

    unique_ports = {
        port for timestamp, port in connections
    }

    port_count = len(unique_ports)

    if port_count < PORT_SCAN_THRESHOLD:
        return []

    # Prevent repeated alerts for the same source/destination
    current_time = time.time()
    previous_alert = last_alert.get(tracking_key, 0)

    if current_time - previous_alert < ALERT_COOLDOWN:
        return []

    last_alert[tracking_key] = current_time

    return [
        {
            "rule_name": "Network Port Scan",
            "severity": "medium",
            "description": (
                "Multiple connection attempts to "
                f"{port_count} unique destination ports "
                f"from {source_ip} to {destination_ip} "
                f"within {PORT_SCAN_WINDOW} seconds."
            ),
            "detail": {
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "unique_destination_ports": port_count,
                "threshold": PORT_SCAN_THRESHOLD,
                "window_seconds": PORT_SCAN_WINDOW,
                "ports": sorted(unique_ports)
            }
        }
    ]


# ============================================================
# WINDOWS SYSMON EVENT ID 1: PROCESS CREATION
# ============================================================

def detect_suspicious_process(event):
    if event.get("event_type") != "Sysmon":
        return []

    try:
        event_id = int(event.get("event_id", -1))
    except (ValueError, TypeError):
        return []

    # Event ID 1 = Process Creation
    if event_id != 1:
        return []

    detail = event.get("detail", {})

    image = str(detail.get("Image", "")).lower()
    parent_image = str(detail.get("ParentImage", "")).lower()
    command_line = str(detail.get("CommandLine", "")).lower()

    detections = []

    # --------------------------------------------------------
    # RULE 1: Suspicious PowerShell flags
    # --------------------------------------------------------

    powershell_process = (
        "powershell.exe" in image
        or "pwsh.exe" in image
    )

    suspicious_flags = (
        "-encodedcommand",
        "-enc ",
        "-executionpolicy bypass",
        "-executionpolicybypass",
        "-ep bypass"
    )

    if powershell_process and any(
        flag in command_line for flag in suspicious_flags
    ):
        detections.append(
            {
                "rule_name": "Suspicious PowerShell Flags",
                "severity": "medium",
                "description": (
                    "PowerShell was launched with an encoded "
                    "command or execution policy bypass flag."
                ),
                "detail": {
                    "image": detail.get("Image"),
                    "parent_image": detail.get("ParentImage"),
                    "command_line": detail.get("CommandLine"),
                    "process_id": detail.get("ProcessId")
                }
            }
        )

    # --------------------------------------------------------
    # RULE 2: Office spawning a command interpreter
    # --------------------------------------------------------

    office_apps = (
        "winword.exe",
        "excel.exe",
        "powerpnt.exe",
        "outlook.exe"
    )

    interpreters = (
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "wscript.exe",
        "cscript.exe"
    )

    parent_is_office = any(
        app in parent_image for app in office_apps
    )

    child_is_interpreter = any(
        interpreter in image for interpreter in interpreters
    )

    if parent_is_office and child_is_interpreter:
        detections.append(
            {
                "rule_name": "Suspicious Process Spawn",
                "severity": "high",
                "description": (
                    "A command interpreter was spawned "
                    "by a Microsoft Office application."
                ),
                "detail": {
                    "parent_image": detail.get("ParentImage"),
                    "child_image": detail.get("Image"),
                    "command_line": detail.get("CommandLine"),
                    "parent_process_id": detail.get("ParentProcessId"),
                    "process_id": detail.get("ProcessId")
                }
            }
        )

    return detections


# ============================================================
# WINDOWS SYSMON EVENT ID 3: NETWORK CONNECTION
# ============================================================

def detect_suspicious_network_process(event):
    if event.get("source_type") != "host":
        return []

    if event.get("event_type") != "Sysmon":
        return []

    try:
        event_id = int(event.get("event_id", -1))
    except (ValueError, TypeError):
        return []

    # Event ID 3 = Network Connection
    if event_id != 3:
        return []

    detail = event.get("detail", {})

    image = str(detail.get("Image", "")).lower()
    initiated = str(detail.get("Initiated", "")).lower()

    # Focus on outbound connections initiated by PowerShell
    powershell_process = (
        image.endswith("powershell.exe")
        or image.endswith("pwsh.exe")
    )

    if not powershell_process or initiated != "true":
        return []

    destination_ip = str(detail.get("DestinationIp", "Unknown"))
    destination_port = str(detail.get("DestinationPort", "Unknown"))
    destination_host = detail.get("DestinationHostname", "Unknown")

    # Exclude only the known collector IP AND port.
    # Other connections to port 5000 remain eligible for detection.
    if (
        destination_ip == TRUSTED_COLLECTOR_IP
        and destination_port == str(TRUSTED_COLLECTOR_PORT)
    ):
        return []

    return [
        {
            "rule_name": "PowerShell Network Connection",
            "severity": "medium",
            "description": (
                "PowerShell initiated a network connection "
                f"to {destination_ip}:{destination_port}."
            ),
            "detail": {
                "process": detail.get("Image"),
                "source_ip": detail.get("SourceIp"),
                "destination_ip": destination_ip,
                "destination_hostname": destination_host,
                "destination_port": destination_port,
                "protocol": detail.get("Protocol"),
                "initiated": detail.get("Initiated"),
                "user": detail.get("User"),
                "process_id": detail.get("ProcessId")
            }
        }
    ]

