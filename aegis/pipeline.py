from aegis.ingestion import load_events
from aegis.validation import validate_event
from aegis.normalisation import normalise_event


def process_events(file_path):

    raw_events = load_events(file_path)

    accepted = []
    rejected = []
    seen_ids = set()

    for index, event in enumerate(raw_events):

        valid, reason = validate_event(event)

        if not valid:
            rejected.append({
                "index": index,
                "reason": reason
            })
            continue

        event = normalise_event(event)

        if event["event_id"] in seen_ids:
            rejected.append({
                "index": index,
                "reason": "Duplicate event ID"
            })
            continue

        seen_ids.add(event["event_id"])
        accepted.append(event)

    return {
        "total": len(raw_events),
        "accepted": accepted,
        "rejected": rejected
    }