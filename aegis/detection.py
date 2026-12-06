from collections import defaultdict
from datetime import datetime, timedelta


FAILURE_THRESHOLD = 3
TIME_WINDOW = timedelta(minutes=5)


def create_alert(rule_id, title, severity, events, mitre):

    return {
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "source_ip": events[-1]["source_ip"],
        "username": events[-1]["username"],
        "timestamp": events[-1]["timestamp"],
        "evidence": [e["event_id"] for e in events],
        "mitre_attack": mitre,
        "status": "open"
    }


def detect_threats(events):

    alerts = []
    failed_logins = defaultdict(list)

    ordered_events = sorted(
        events,
        key=lambda e: datetime.fromisoformat(e["timestamp"])
    )

    for event in ordered_events:

        event_type = event["event_type"]
        current_time = datetime.fromisoformat(event["timestamp"])

        key = (
            event["source_ip"],
            event["username"]
        )

        failed_logins[key] = [
            e for e in failed_logins[key]
            if current_time - datetime.fromisoformat(
                e["timestamp"]
            ) <= TIME_WINDOW
        ]

        # Rule 1: Potential brute-force attack

        if event_type == "authentication_failure":

            failed_logins[key].append(event)

            if len(failed_logins[key]) == FAILURE_THRESHOLD:

                alerts.append(
                    create_alert(
                        "AEGIS-001",
                        "Potential brute-force attack",
                        "high",
                        failed_logins[key],
                        "T1110"
                    )
                )

        # Rule 2: Suspicious successful login

        elif event_type == "authentication_success":

            if len(failed_logins[key]) >= FAILURE_THRESHOLD:

                alerts.append(
                    create_alert(
                        "AEGIS-002",
                        "Successful login after repeated failures",
                        "high",
                        failed_logins[key] + [event],
                        "T1078 (potential)"
                    )
                )

            failed_logins[key].clear()

        # Rule 3: Malware alert

        elif event_type == "malware_detected":

            alerts.append(
                create_alert(
                    "AEGIS-003",
                    "Reported malware detection",
                    "critical",
                    [event],
                    None
                )
            )

        # Rule 4: Privilege escalation

        elif event_type == "privilege_escalation":

            alerts.append(
                create_alert(
                    "AEGIS-004",
                    "Reported privilege escalation",
                    "high",
                    [event],
                    "TA0004"
                )
            )

    return alerts