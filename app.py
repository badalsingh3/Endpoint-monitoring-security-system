
from flask import Flask, request, jsonify, render_template
import logging
import json

from database import (
    initialize_database,
    insert_event,
    insert_alert,
    get_connection
)

from rules import evaluate_event


app = Flask(__name__)

# ============================================================
# FLASK CONFIGURATION
# ============================================================

# Hide Werkzeug HTTP access logs.
logging.getLogger("werkzeug").setLevel(logging.ERROR)


# ============================================================
# DATABASE INITIALIZATION
# ============================================================

initialize_database()


# ============================================================
# NORMAL EVENT DISPLAY
# ============================================================

def print_event_summary(event, db_event_id, alert_count):

    hostname = event.get("hostname", "?")
    source_type = event.get("source_type", "?")
    event_type = event.get("event_type", "?")
    event_id = event.get("event_id", "?")

    detail = event.get("detail", {})

    # Network event
    if source_type == "network":

        source_ip = detail.get(
            "id.orig_h",
            detail.get("source_ip", "?")
        )

        source_port = detail.get(
            "id.orig_p",
            detail.get("source_port", "?")
        )

        destination_ip = detail.get(
            "id.resp_h",
            detail.get("destination_ip", "?")
        )

        destination_port = detail.get(
            "id.resp_p",
            detail.get("destination_port", "?")
        )

        state = detail.get(
            "conn_state",
            detail.get("connection_state", "?")
        )

        print(
            f"[EVENT] NETWORK | "
            f"{hostname:<15} | "
            f"{source_ip}:{source_port} -> "
            f"{destination_ip}:{destination_port} | "
            f"{state} | "
            f"DB={db_event_id} | "
            f"alerts={alert_count}"
        )

    # Host / Sysmon / syslog event
    else:

        print(
            f"[EVENT] HOST    | "
            f"{hostname:<15} | "
            f"{event_type:<15} | "
            f"EID={event_id} | "
            f"DB={db_event_id} | "
            f"alerts={alert_count}"
        )


# ============================================================
# SECURITY ALERT DISPLAY
# ============================================================

def print_alert(detection, event, db_event_id, alert_id):

    rule_name = detection.get(
        "rule_name",
        "Unknown Rule"
    )

    severity = detection.get(
        "severity",
        "unknown"
    )

    description = detection.get(
        "description",
        "No description provided."
    )

    hostname = event.get(
        "hostname",
        "unknown"
    )

    source_type = event.get(
        "source_type",
        "unknown"
    )

    detail = detection.get(
        "detail",
        {}
    )

    print()
    print()
    print("=" * 75)
    print("                         SECURITY ALERT")
    print("=" * 75)

    print(f"Rule       : {rule_name}")
    print(f"Severity   : {severity.upper()}")
    print(f"Hostname   : {hostname}")
    print(f"Source     : {source_type}")
    print(f"Event ID   : {db_event_id}")
    print(f"Alert ID   : {alert_id}")

    print()
    print("Description:")
    print(f"  {description}")

    if detail:

        print()
        print("Detection Details:")

        for key, value in detail.items():
            print(f"  {key:<28}: {value}")

    print("=" * 75)
    print()


# ============================================================
# INGEST ENDPOINT
# ============================================================

@app.route("/ingest", methods=["POST"])
def ingest():

    # Parse JSON
    event = request.get_json(silent=True)

    if event is None:

        print()
        print("[ERROR] Invalid JSON received")

        try:
            raw_body = request.get_data(as_text=True)
            print("[ERROR] Raw request body:")
            print(raw_body[:5000])

        except Exception as error:
            print(f"[ERROR] Could not read raw body: {error}")

        return jsonify({
            "status": "error",
            "message": "Request body is not valid JSON"
        }), 400

    # Validate required fields
    required_fields = [
        "hostname",
        "source_type",
        "event_type"
    ]

    missing_fields = [
        field
        for field in required_fields
        if field not in event
    ]

    if missing_fields:

        print()
        print(f"[ERROR] Missing required fields: {missing_fields}")

        return jsonify({
            "status": "error",
            "message": "Missing required fields",
            "fields": missing_fields
        }), 400

    # Validate source type
    if event["source_type"] not in ["host", "network"]:

        print()
        print(f"[ERROR] Invalid source_type: {event['source_type']}")

        return jsonify({
            "status": "error",
            "message": "source_type must be 'host' or 'network'"
        }), 400

    hostname = event.get("hostname")
    source_type = event.get("source_type")

    # STEP 1: Store event
    try:
        db_event_id = insert_event(event)

    except Exception as error:

        print()
        print("=" * 75)
        print("[DATABASE ERROR]")
        print("=" * 75)
        print(error)
        print("=" * 75)
        print()

        return jsonify({
            "status": "error",
            "message": "Failed to store event",
            "error": str(error)
        }), 500

    # STEP 2: Run detection engine
    try:
        detections = evaluate_event(event)

    except Exception as error:

        print()
        print("=" * 75)
        print("[DETECTION ENGINE ERROR]")
        print("=" * 75)
        print(error)
        print("=" * 75)
        print()

        return jsonify({
            "status": "error",
            "message": "Event stored but detection evaluation failed",
            "event_id": db_event_id,
            "error": str(error)
        }), 500

    # STEP 3: Store generated alerts
    alert_ids = []

    for detection in detections:

        try:
            alert_id = insert_alert(
                detection,
                db_event_id,
                hostname,
                source_type
            )

            alert_ids.append(alert_id)

            print_alert(
                detection,
                event,
                db_event_id,
                alert_id
            )

        except Exception as error:

            print()
            print("[ALERT DATABASE ERROR]")
            print(error)
            print()

    # STEP 4: Normal event output
    print_event_summary(
        event,
        db_event_id,
        len(alert_ids)
    )

    # STEP 5: Response
    return jsonify({
        "status": "success",
        "message": "Event ingested",
        "event_id": db_event_id,
        "alerts_generated": len(alert_ids),
        "alert_ids": alert_ids
    }), 201


# ============================================================
# HEALTH CHECK
# ============================================================

@app.route("/health", methods=["GET"])
def health():

    return jsonify({
        "status": "healthy"
    }), 200


# ============================================================
# DASHBOARD PAGE
# ============================================================

@app.route("/", methods=["GET"])
def dashboard():

    return render_template("index.html")


# ============================================================
# DASHBOARD API: STATISTICS
# ============================================================

@app.route("/api/stats", methods=["GET"])
def api_stats():

    conn = get_connection()

    try:
        row = conn.execute("""
            SELECT
                COUNT(*) AS total_events,
                SUM(
                    CASE WHEN source_type = 'host'
                    THEN 1 ELSE 0 END
                ) AS host_events,
                SUM(
                    CASE WHEN source_type = 'network'
                    THEN 1 ELSE 0 END
                ) AS network_events
            FROM raw_events
        """).fetchone()

        alert_row = conn.execute("""
            SELECT COUNT(*) AS total_alerts
            FROM alerts
        """).fetchone()

        return jsonify({
            "total_events": row["total_events"] or 0,
            "host_events": row["host_events"] or 0,
            "network_events": row["network_events"] or 0,
            "total_alerts": alert_row["total_alerts"] or 0
        }), 200

    finally:
        conn.close()


# ============================================================
# DASHBOARD API: RECENT EVENTS
# ============================================================

@app.route("/api/events", methods=["GET"])
def api_events():

    try:
        limit = max(
            1,
            min(int(request.args.get("limit", 25)), 100)
        )
    except (TypeError, ValueError):
        limit = 25

    source_type = request.args.get(
        "source_type", ""
    ).strip().lower()

    conn = get_connection()

    try:
        query = """
            SELECT
                id,
                hostname,
                source_type,
                event_type,
                event_id,
                detail,
                timestamp,
                received_at
            FROM raw_events
        """

        params = []

        if source_type in ("host", "network"):
            query += " WHERE source_type = ?"
            params.append(source_type)

        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)

        rows = conn.execute(query, params).fetchall()

        result = []

        for row in rows:
            item = dict(row)

            try:
                item["detail"] = json.loads(
                    item["detail"] or "{}"
                )
            except (TypeError, json.JSONDecodeError):
                item["detail"] = {
                    "raw": item["detail"]
                }

            result.append(item)

        return jsonify(result), 200

    finally:
        conn.close()


# ============================================================
# DASHBOARD API: RECENT ALERTS
# ============================================================

@app.route("/api/alerts", methods=["GET"])
def api_alerts():

    try:
        limit = max(
            1,
            min(int(request.args.get("limit", 12)), 100)
        )
    except (TypeError, ValueError):
        limit = 12

    conn = get_connection()

    try:
        rows = conn.execute("""
            SELECT
                id,
                rule_name,
                severity,
                event_id,
                hostname,
                source_type,
                detail,
                created_at
            FROM alerts
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()

        result = []

        for row in rows:
            item = dict(row)

            try:
                item["detail"] = json.loads(
                    item["detail"] or "{}"
                )
            except (TypeError, json.JSONDecodeError):
                item["detail"] = {
                    "raw": item["detail"]
                }

            result.append(item)

        return jsonify(result), 200

    finally:
        conn.close()


# ============================================================
# APPLICATION START
# ============================================================

if __name__ == "__main__":

    print()
    print("=" * 75)
    print("              ENDPOINT SECURITY MONITORING SYSTEM")
    print("=" * 75)
    print("Collector    : Flask")
    print("Endpoint     : POST /ingest")
    print("Dashboard    : GET  /")
    print("Detection    : Rule Engine")
    print("Storage      : SQLite")
    print("Sources      : Sysmon + Zeek + syslog")
    print("Status       : RUNNING")
    print("=" * 75)
    print()

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False
    )

