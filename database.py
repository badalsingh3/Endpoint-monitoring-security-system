import sqlite3
import json
from datetime import datetime, timezone

DATABASE = "data/events.db"


def get_connection():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def initialize_database():
    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS raw_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            hostname TEXT NOT NULL,
            source_type TEXT NOT NULL,
            event_type TEXT NOT NULL,
            event_id TEXT,
            detail TEXT,
            timestamp TEXT,
            received_at TEXT NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            rule_name TEXT NOT NULL,
            severity TEXT NOT NULL,
            event_id INTEGER,
            hostname TEXT NOT NULL,
            source_type TEXT NOT NULL,
            detail TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY (event_id) REFERENCES raw_events(id)
        )
    """)

    conn.commit()
    conn.close()


def insert_event(event):
    conn = get_connection()
    cursor = conn.cursor()

    received_at = datetime.now(timezone.utc).isoformat()

    cursor.execute("""
        INSERT INTO raw_events (
            hostname,
            source_type,
            event_type,
            event_id,
            detail,
            timestamp,
            received_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        event["hostname"],
        event["source_type"],
        event["event_type"],
        event.get("event_id"),
        json.dumps(event.get("detail", {})),
        event.get("timestamp"),
        received_at
    ))

    event_id = cursor.lastrowid

    conn.commit()
    conn.close()

    return event_id


def insert_alert(alert, event_id, hostname, source_type):
    conn = get_connection()
    cursor = conn.cursor()

    created_at = datetime.now(timezone.utc).isoformat()

    cursor.execute("""
        INSERT INTO alerts (
            rule_name,
            severity,
            event_id,
            hostname,
            source_type,
            detail,
            created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        alert["rule_name"],
        alert["severity"],
        event_id,
        hostname,
        source_type,
        json.dumps(alert.get("detail", {})),
        created_at
    ))

    alert_id = cursor.lastrowid

    conn.commit()
    conn.close()

    return alert_id
