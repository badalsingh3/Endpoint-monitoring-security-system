# Endpoint Security Monitoring System (ESMS)

A centralized security monitoring system that collects endpoint and network telemetry from Windows and Linux machines, analyzes events using Python-based detection rules, and displays security events and alerts through a live web dashboard.

## Overview

The Endpoint Security Monitoring System (ESMS) is a lightweight security monitoring platform built to demonstrate how endpoint telemetry and network activity can be collected, centralized, analyzed, and investigated.

The system integrates **Windows Sysmon**, **Ubuntu system logs**, and **Zeek network connection logs** with a centralized Flask-based monitoring server.

Events are transmitted over a private Tailscale network, stored in an SQLite database, evaluated by a Python rule engine, and presented through a web-based dashboard.

## Architecture

![ESMS Architecture](ESMS_Architecture.png)

## System Components

| Component | Technology | Purpose |
|---|---|---|
| Windows endpoint | Windows 10, Sysmon | Generates endpoint telemetry |
| Windows log shipper | PowerShell | Collects and forwards Sysmon events |
| Network monitoring | Zeek | Captures and logs network connections |
| Ubuntu log shipper | Python, systemd journal | Forwards Ubuntu system logs |
| Zeek shipper | Python | Reads and forwards Zeek connection logs |
| Private networking | Tailscale | Connects monitoring components |
| Central collector | Python, Flask | Receives and processes incoming events |
| Database | SQLite | Stores raw events and generated alerts |
| Detection engine | Python | Evaluates events against detection rules |
| Dashboard | HTML, CSS, JavaScript | Displays events, alerts, and statistics |

## Detection Capabilities

The Python rule engine currently implements the following detection rules:

| Detection Rule | Description | Data Source |
|---|---|---|
| Suspicious PowerShell Flags | Identifies potentially suspicious PowerShell execution flags | Windows Sysmon |
| PowerShell Network Connection | Detects PowerShell network connection activity | Windows Sysmon |
| Office Application Spawning Command Interpreter | Detects command interpreters spawned by Microsoft Office applications | Windows Sysmon |
| Network Port Scan | Identifies potential port scanning based on multiple unique destination ports within a time window | Zeek |

The detection engine evaluates incoming events and generates alerts when configured rule conditions are satisfied.

## Dashboard Features

- **Security Overview:** Displays total events, detection count, host events, and network events.
- **Recent Detections:** Displays generated alerts with severity, detection name, host, source, and timestamp.
- **Live Event Feed:** Displays incoming events and rule-triggered alerts with automatic refresh and pause/resume functionality.
- **Event Explorer:** Supports searching, filtering, inspecting event details, and viewing raw JSON data.

## Data Flow

1. Sysmon generates endpoint telemetry on the Windows machine.
2. A PowerShell shipper reads Sysmon events and forwards them as JSON.
3. Zeek generates network connection logs on Ubuntu.
4. A Python shipper reads Zeek logs and forwards connection records.
5. Another Python shipper collects Ubuntu system journal entries.
6. Events are transmitted to the central Flask ingestion API over the Tailscale network.
7. The collector processes incoming events and stores them in SQLite.
8. The Python rule engine evaluates events against configured detection rules.
9. Matching events generate alerts, which are stored in the database.
10. The web dashboard retrieves and displays events and alerts through the API.

## Repository Structure

```text
Endpoint-monitoring-security-system/
│
├── app.py
├── database.py
├── rules.py
│
├── static/
│   ├── dashboard.css
│   └── dashboard.js
│
├── templates/
│   └── index.html
│
├── Windows/
│   └── shipper.ps1
│
├── Ubuntu/
│   ├── log_shipper.py
│   └── zeek_shipper.py
│
├── ESMS_Architecture.png
└── README.md
```

## Technology Stack

- **Programming:** Python, PowerShell
- **Backend:** Flask
- **Database:** SQLite
- **Endpoint Telemetry:** Sysmon
- **Network Monitoring:** Zeek
- **Log Collection:** systemd journal
- **Frontend:** HTML, CSS, JavaScript
- **Networking:** Tailscale
- **Operating Systems:** Windows 10, Ubuntu Linux

## Running the Central Monitoring Server

Clone the repository:

```bash
git clone git@github.com:badalsingh3/Endpoint-monitoring-security-system.git

cd Endpoint-monitoring-security-system
```

Install the required Python packages:

```bash
pip install flask requests
```

Start the Flask collector:

```bash
python3 app.py
```

The collector listens on port `5000`.

### API Endpoints

| Endpoint | Purpose |
|---|---|
| `/ingest` | Receives incoming telemetry |
| `/api/events` | Retrieves collected events |
| `/api/alerts` | Retrieves generated alerts |
| `/api/stats` | Provides dashboard statistics |
| `/health` | Health-check endpoint |

## Shipper Configuration

Before running the shippers, configure the collector address in each script.

- **Windows:** Update the `$Collector` variable in `Windows/shipper.ps1`.
- **Ubuntu system logs:** Update `COLLECTOR_URL` in `Ubuntu/log_shipper.py`.
- **Zeek:** Update `API_URL` and `ZEEK_LOG` in `Ubuntu/zeek_shipper.py`.

Ensure the required permissions and dependencies are available on each monitored machine.

## Security Considerations

- The collector is designed to communicate over a private Tailscale network.
- Do not expose the ingestion endpoint directly to the public internet.
- The current implementation uses HTTP over the Tailscale network, rather than application-level HTTPS.
- The ingestion endpoint should be extended with authentication and stronger input validation before production deployment.
- Avoid committing actual event logs, database files, credentials, or private configuration values.

## Project Goals

This project was developed to gain practical experience with:

- Endpoint telemetry collection and centralized logging.
- Windows Sysmon event analysis.
- Linux system log monitoring.
- Network monitoring using Zeek.
- Python-based security detection engineering.
- Event normalization and structured storage.
- Security alert generation and investigation.
- Building a centralized monitoring dashboard.

## Disclaimer

ESMS is an educational and portfolio project intended for controlled lab environments. It is not a replacement for a production-grade SIEM or enterprise endpoint detection and response platform.
