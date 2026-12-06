from datetime import datetime, timedelta, timezone
from aegis.detection import detect_threats


def make_event(
    event_id,
    event_type,
    minute=0,
    ip="192.168.1.25",
    username="admin"
):

    timestamp = datetime(
        2026, 12, 6, 7, 0,
        tzinfo=timezone.utc
    ) + timedelta(minutes=minute)

    return {
        "event_id": event_id,
        "timestamp": timestamp.isoformat(),
        "source_ip": ip,
        "event_type": event_type,
        "username": username,
        "severity": "medium"
    }


def test_brute_force():

    events = [
        make_event("1", "authentication_failure", 0),
        make_event("2", "authentication_failure", 1),
        make_event("3", "authentication_failure", 2)
    ]

    alerts = detect_threats(events)

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "AEGIS-001"


def test_normal_login():

    events = [
        make_event("1", "authentication_success")
    ]

    assert detect_threats(events) == []


def test_suspicious_success():

    events = [
        make_event("1", "authentication_failure", 0),
        make_event("2", "authentication_failure", 1),
        make_event("3", "authentication_failure", 2),
        make_event("4", "authentication_success", 3)
    ]

    alerts = detect_threats(events)

    assert len(alerts) == 2
    assert alerts[1]["rule_id"] == "AEGIS-002"


def test_malware_detection():

    events = [
        make_event("1", "malware_detected")
    ]

    alerts = detect_threats(events)

    assert alerts[0]["rule_id"] == "AEGIS-003"
    assert alerts[0]["severity"] == "critical"


def test_privilege_escalation():

    events = [
        make_event("1", "privilege_escalation")
    ]

    alerts = detect_threats(events)

    assert alerts[0]["rule_id"] == "AEGIS-004"


def test_expired_time_window():

    events = [
        make_event("1", "authentication_failure", 0),
        make_event("2", "authentication_failure", 10),
        make_event("3", "authentication_failure", 20)
    ]

    assert detect_threats(events) == []


def test_different_source_ips():

    events = [
        make_event("1", "authentication_failure", 0,
                   ip="192.168.1.10"),

        make_event("2", "authentication_failure", 1,
                   ip="192.168.1.20"),

        make_event("3", "authentication_failure", 2,
                   ip="192.168.1.30")
    ]

    assert detect_threats(events) == []


def test_empty_events():

    assert detect_threats([]) == []