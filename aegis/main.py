from aegis.pipeline import process_events

APP_NAME = "AegisSOC"
VERSION = "0.2.0"


def main():

    print("=" * 60)
    print(f"{APP_NAME} v{VERSION}")
    print("Autonomous AI Security Operations Platform")
    print("=" * 60)

    results = process_events("samples/security_events.json")

    print("[+] Security processing pipeline completed")
    print(f"[+] Total events: {results['total']}")
    print(f"[+] Accepted events: {len(results['accepted'])}")
    print(f"[+] Rejected events: {len(results['rejected'])}")

    print("\n--- Security Events ---")

    for event in results["accepted"]:
        print(
            f"{event['event_id']} | "
            f"{event['event_type']} | "
            f"{event['source_ip']} | "
            f"{event['severity']}"
        )

    for rejection in results["rejected"]:
        print(f"[!] Rejected: {rejection}")


if __name__ == "__main__":
    main()