from datetime import datetime
from ipaddress import ip_address


REQUIRED_FIELDS = {
    "event_id",
    "timestamp",
    "source_ip",
    "event_type",
    "username",
    "severity"
}

VALID_SEVERITIES = {
    "low",
    "medium",
    "high",
    "critical"
}

VALID_EVENT_TYPES = {
    "authentication_failure",
    "authentication_success",
    "malware_detected",
    "suspicious_connection",
    "privilege_escalation"
}


def validate_event(event):

    if not isinstance(event, dict):
        return False, "Event must be a dictionary"

    missing = REQUIRED_FIELDS - event.keys()

    if missing:
        return False, f"Missing fields: {missing}"

    for field in REQUIRED_FIELDS:
        if not isinstance(event[field], str) or not event[field].strip():
            return False, f"Invalid field: {field}"

    try:
        ip_address(event["source_ip"])
    except ValueError:
        return False, "Invalid IP address"

    try:
        timestamp = datetime.fromisoformat(event["timestamp"])

        if timestamp.tzinfo is None:
            return False, "Timestamp requires a timezone"

    except ValueError:
        return False, "Invalid timestamp"

    if event["severity"] not in VALID_SEVERITIES:
        return False, "Invalid severity"

    if event["event_type"] not in VALID_EVENT_TYPES:
        return False, "Invalid event type"

    return True, "Valid event"