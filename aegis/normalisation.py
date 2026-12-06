from datetime import datetime, timezone
from ipaddress import ip_address


def normalise_event(event):
    normalised = event.copy()

    normalised["event_id"] = event["event_id"].strip()

    normalised["timestamp"] = (
        datetime.fromisoformat(event["timestamp"])
        .astimezone(timezone.utc)
        .isoformat()
    )

    normalised["source_ip"] = str(
        ip_address(event["source_ip"])
    )

    normalised["event_type"] = (
        event["event_type"].strip().lower()
    )

    normalised["username"] = event["username"].strip()

    normalised["severity"] = (
        event["severity"].strip().lower()
    )

    return normalised