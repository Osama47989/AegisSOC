from aegis.pipeline import process_events
from aegis.detection import detect_threats

APP_NAME = "AegisSOC"
VERSION = "0.3.0"


def main():

    print("=" * 60)
    print(f"{APP_NAME} v{VERSION}")
    print("Autonomous AI Security Operations Platform")
    print("=" * 60)

    results = process_events("samples/security_events.json")

    alerts = detect_threats(results["accepted"])

    print("\n--- Security Operations Summary ---")

    print(f"Total events: {results['total']}")
    print(f"Accepted events: {len(results['accepted'])}")
    print(f"Rejected events: {len(results['rejected'])}")
    print(f"Security alerts: {len(alerts)}")

    print("\n--- Detected Security Threats ---")

    for alert in alerts:

        print("-" * 60)
        print(f"Rule: {alert['rule_id']}")
        print(f"Threat: {alert['title']}")
        print(f"Severity: {alert['severity'].upper()}")
        print(f"Source IP: {alert['source_ip']}")
        print(f"Username: {alert['username']}")
        print(f"Timestamp: {alert['timestamp']}")
        print(f"MITRE ATT&CK: {alert['mitre_attack']}")
        print(f"Evidence: {', '.join(alert['evidence'])}")
        print(f"Status: {alert['status']}")

    print("=" * 60)


if __name__ == "__main__":
    main()