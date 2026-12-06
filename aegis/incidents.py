import sqlite3
import json
import hashlib

from pathlib import Path
from datetime import datetime, timezone


DB_PATH = Path("reports/aegis.db")

VALID_TRANSITIONS = {
    "open": {"triaged"},
    "triaged": {"investigating"},
    "investigating": {"remediation_pending"},
    "remediation_pending": {"resolved"},
    "resolved": {"closed"},
    "closed": set()
}


def utc_now():

    return datetime.now(timezone.utc).isoformat()


def initialize_database():

    DB_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with sqlite3.connect(DB_PATH) as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS incidents (
                incident_id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT NOT NULL,
                source TEXT NOT NULL,
                evidence TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS incident_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id TEXT NOT NULL,
                action TEXT NOT NULL,
                timestamp TEXT NOT NULL
            )
        """)


def create_incident(
    title,
    severity,
    source,
    evidence
):

    initialize_database()

    fingerprint = json.dumps(
        {
            "source": source,
            "evidence": evidence
        },
        sort_keys=True
    )

    incident_id = "INC-" + hashlib.sha256(
        fingerprint.encode("utf-8")
    ).hexdigest()[:16].upper()

    timestamp = utc_now()

    with sqlite3.connect(DB_PATH) as connection:

        cursor = connection.execute("""
            INSERT OR IGNORE INTO incidents
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            incident_id,
            title,
            severity,
            "open",
            source,
            json.dumps(evidence),
            timestamp,
            timestamp
        ))

        if cursor.rowcount == 1:

            connection.execute("""
                INSERT INTO incident_history
                (incident_id, action, timestamp)
                VALUES (?, ?, ?)
            """, (
                incident_id,
                "Incident created",
                timestamp
            ))

    return incident_id


def list_incidents():

    initialize_database()

    with sqlite3.connect(DB_PATH) as connection:

        connection.row_factory = sqlite3.Row

        rows = connection.execute("""
            SELECT * FROM incidents
            ORDER BY created_at DESC
        """).fetchall()

        return [dict(row) for row in rows]


def update_incident_status(
    incident_id,
    new_status
):

    initialize_database()

    with sqlite3.connect(DB_PATH) as connection:

        connection.execute("BEGIN IMMEDIATE")

        row = connection.execute("""
            SELECT status FROM incidents
            WHERE incident_id = ?
        """, (incident_id,)).fetchone()

        if row is None:

            raise ValueError("Incident not found")

        old_status = row[0]

        if new_status not in VALID_TRANSITIONS[old_status]:

            raise ValueError(
                f"Invalid transition: "
                f"{old_status} -> {new_status}"
            )

        timestamp = utc_now()

        connection.execute("""
            UPDATE incidents
            SET status = ?, updated_at = ?
            WHERE incident_id = ?
        """, (
            new_status,
            timestamp,
            incident_id
        ))

        connection.execute("""
            INSERT INTO incident_history
            (incident_id, action, timestamp)
            VALUES (?, ?, ?)
        """, (
            incident_id,
            f"{old_status} -> {new_status}",
            timestamp
        ))


def get_incident_history(incident_id):

    initialize_database()

    with sqlite3.connect(DB_PATH) as connection:

        connection.row_factory = sqlite3.Row

        rows = connection.execute("""
            SELECT * FROM incident_history
            WHERE incident_id = ?
            ORDER BY id
        """, (incident_id,)).fetchall()

        return [dict(row) for row in rows]