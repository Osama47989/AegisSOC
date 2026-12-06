from aegis.pipeline import process_events
from aegis.detection import detect_threats
from aegis.incidents import create_incident


def register_security_incidents(file_path):

    results = process_events(file_path)

    alerts = detect_threats(
        results["accepted"]
    )

    incident_ids = []

    for alert in alerts:

        incident_id = create_incident(
            title=alert["title"],
            severity=alert["severity"],
            source=alert["rule_id"],
            evidence=alert
        )

        incident_ids.append(incident_id)

    return incident_ids