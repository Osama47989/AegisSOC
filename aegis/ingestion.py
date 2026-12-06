import json
from pathlib import Path


def load_events(file_path):
    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(f"Log file not found: {path}")

    with path.open("r", encoding="utf-8-sig") as file:
        events = json.load(file)

    if not isinstance(events, list):
        raise ValueError("Expected a list of security events")

    return events