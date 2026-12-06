import sqlite3
import json
import uuid

from aegis.incidents import DB_PATH, utc_now


def initialize_remediation_database():

    DB_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with sqlite3.connect(DB_PATH) as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS remediation (
                remediation_id TEXT PRIMARY KEY,
                vulnerability_id TEXT NOT NULL,
                package TEXT NOT NULL,
                current_version TEXT,
                fixed_version TEXT,
                recommendation TEXT NOT NULL,
                priority TEXT NOT NULL,
                status TEXT NOT NULL,
                approved_by TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS remediation_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                remediation_id TEXT NOT NULL,
                action TEXT NOT NULL,
                actor TEXT NOT NULL,
                timestamp TEXT NOT NULL
            )
        """)


def propose_remediation(finding, priority):

    initialize_remediation_database()

    remediation_id = (
        "REM-" + uuid.uuid4().hex[:16].upper()
    )

    fixed_version = finding.get("fixed_version")

    if fixed_version:
        recommendation = (
            "Review vendor advisories and select "
            "a supported, compatible patched version."
        )
    else:
        recommendation = (
            "Review vendor mitigations and determine "
            "an appropriate remediation strategy."
        )

    timestamp = utc_now()

    with sqlite3.connect(DB_PATH) as connection:

        connection.execute("""
            INSERT INTO remediation
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            remediation_id,
            finding["vulnerability_id"],
            finding["package"],
            finding.get("installed_version"),
            fixed_version,
            recommendation,
            priority,
            "pending_approval",
            None,
            timestamp,
            timestamp
        ))

        connection.execute("""
            INSERT INTO remediation_history
            (remediation_id, action, actor, timestamp)
            VALUES (?, ?, ?, ?)
        """, (
            remediation_id,
            "Remediation proposed",
            "AegisSOC",
            timestamp
        ))

    return remediation_id


def list_remediations():

    initialize_remediation_database()

    with sqlite3.connect(DB_PATH) as connection:

        connection.row_factory = sqlite3.Row

        rows = connection.execute("""
            SELECT * FROM remediation
            ORDER BY created_at DESC
        """).fetchall()

        return [dict(row) for row in rows]


def review_remediation(
    remediation_id,
    approved,
    reviewer
):

    if not isinstance(approved, bool):
        raise ValueError("Approval must be Boolean")

    if not isinstance(reviewer, str) or not reviewer.strip():
        raise ValueError("Reviewer identity is required")

    initialize_remediation_database()

    with sqlite3.connect(DB_PATH) as connection:

        connection.execute("BEGIN IMMEDIATE")

        row = connection.execute("""
            SELECT status FROM remediation
            WHERE remediation_id = ?
        """, (remediation_id,)).fetchone()

        if row is None:
            raise ValueError("Remediation not found")

        if row[0] != "pending_approval":
            raise ValueError("Remediation already reviewed")

        status = "approved" if approved else "rejected"

        timestamp = utc_now()

        connection.execute("""
            UPDATE remediation
            SET status = ?,
                approved_by = ?,
                updated_at = ?
            WHERE remediation_id = ?
        """, (
            status,
            reviewer if approved else None,
            timestamp,
            remediation_id
        ))

        connection.execute("""
            INSERT INTO remediation_history
            (remediation_id, action, actor, timestamp)
            VALUES (?, ?, ?, ?)
        """, (
            remediation_id,
            status,
            reviewer,
            timestamp
        ))

    return status


def require_approval(remediation_id):

    initialize_remediation_database()

    with sqlite3.connect(DB_PATH) as connection:

        row = connection.execute("""
            SELECT status, approved_by
            FROM remediation
            WHERE remediation_id = ?
        """, (remediation_id,)).fetchone()

    if row is None:
        raise ValueError("Remediation not found")

    if row[0] != "approved" or not row[1]:
        raise PermissionError(
            "Remediation has not been approved"
        )

    return True


def get_remediation_history(remediation_id):

    initialize_remediation_database()

    with sqlite3.connect(DB_PATH) as connection:

        connection.row_factory = sqlite3.Row

        rows = connection.execute("""
            SELECT * FROM remediation_history
            WHERE remediation_id = ?
            ORDER BY id
        """, (remediation_id,)).fetchall()

        return [dict(row) for row in rows]