import json
import time
import platform

from pathlib import Path
from datetime import datetime, timezone
from collections import Counter

from aegis.detection import detect_threats
from aegis.pipeline import process_events


def generate_event(
    event_id,
    event_type,
    source_ip,
    username,
    timestamp,
    severity="medium"
):

    return {
        "event_id": event_id,
        "event_type": event_type,
        "source_ip": source_ip,
        "username": username,
        "timestamp": timestamp,
        "severity": severity
    }


def evaluate_detection():

    scenarios = [
        {
            "name": "Brute force",
            "expected": ["AEGIS-001"],
            "events": [
                generate_event(
                    f"EVT-{i}",
                    "authentication_failure",
                    "192.168.1.10",
                    "admin",
                    f"2026-12-06T10:0{i}:00+00:00"
                )
                for i in range(3)
            ]
        },
        {
            "name": "Normal authentication",
            "expected": [],
            "events": [
                generate_event(
                    "EVT-100",
                    "authentication_success",
                    "192.168.1.20",
                    "employee",
                    "2026-12-06T10:00:00+00:00"
                )
            ]
        },
        {
            "name": "Malware detection",
            "expected": ["AEGIS-003"],
            "events": [
                generate_event(
                    "EVT-200",
                    "malware_detected",
                    "192.168.1.30",
                    "employee",
                    "2026-12-06T10:00:00+00:00",
                    "critical"
                )
            ]
        },
        {
            "name": "Privilege escalation",
            "expected": ["AEGIS-004"],
            "events": [
                generate_event(
                    "EVT-300",
                    "privilege_escalation",
                    "192.168.1.40",
                    "employee",
                    "2026-12-06T10:00:00+00:00",
                    "high"
                )
            ]
        },
        {
            "name": "Suspicious successful login",
            "expected": [
                "AEGIS-001",
                "AEGIS-002"
            ],
            "events": [
                generate_event(
                    f"EVT-{400+i}",
                    "authentication_failure",
                    "192.168.1.50",
                    "admin",
                    f"2026-12-06T10:0{i}:00+00:00"
                )
                for i in range(3)
            ] + [
                generate_event(
                    "EVT-403",
                    "authentication_success",
                    "192.168.1.50",
                    "admin",
                    "2026-12-06T10:03:00+00:00"
                )
            ]
        }
    ]

    tp = 0
    fp = 0
    fn = 0

    results = []

    for scenario in scenarios:

        alerts = detect_threats(
            scenario["events"]
        )

        actual = Counter(
            alert["rule_id"]
            for alert in alerts
        )

        expected = Counter(
            scenario["expected"]
        )

        tp += sum(
            (actual & expected).values()
        )

        fp += sum(
            (actual - expected).values()
        )

        fn += sum(
            (expected - actual).values()
        )

        results.append({
            "scenario": scenario["name"],
            "expected": dict(expected),
            "actual": dict(actual),
            "passed": expected == actual
        })

    precision = tp / (tp + fp) if tp + fp else 0

    recall = tp / (tp + fn) if tp + fn else 0

    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall else 0
    )

    return {
        "total_scenarios": len(scenarios),
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "scenario_results": results
    }


def benchmark_detection(total_events=10000):

    events = []

    for i in range(total_events):

        events.append(
            generate_event(
                f"BENCH-{i}",
                "authentication_success",
                f"192.168.1.{i % 250 + 1}",
                f"user_{i}",
                "2026-12-06T12:00:00+00:00",
                "low"
            )
        )

    start = time.perf_counter()

    alerts = detect_threats(events)

    duration = time.perf_counter() - start

    return {
        "events_processed": total_events,
        "alerts_generated": len(alerts),
        "processing_time_seconds": round(duration, 6),
        "events_per_second": round(
            total_events / duration, 2
        ) if duration else None,
        "workload": "Synthetic benign authentication events"
    }


def benchmark_pipeline(iterations=100):

    start = time.perf_counter()

    accepted = 0
    rejected = 0

    for _ in range(iterations):

        result = process_events(
            "samples/security_events.json"
        )

        accepted += len(result["accepted"])
        rejected += len(result["rejected"])

    duration = time.perf_counter() - start

    return {
        "iterations": iterations,
        "accepted_events": accepted,
        "rejected_events": rejected,
        "processing_time_seconds": round(duration, 6),
        "events_per_second": round(
            (accepted + rejected) / duration, 2
        ) if duration else None
    }


def evaluate_remediation():

    path = Path(
        "reports/remediation_verification.json"
    )

    if not path.exists():
        return {"status": "Report unavailable"}

    report = json.loads(
        path.read_text(encoding="utf-8")
    )

    return {
        "before": report["before_count"],
        "after": report["after_count"],
        "resolved": report["resolved_count"],
        "new_findings": report["new_count"],
        "reduction_percentage": report[
            "resolution_percentage"
        ]
    }


def run_evaluation():

    print("[+] Evaluating detection accuracy")

    detection = evaluate_detection()

    print("[+] Benchmarking detection engine")

    throughput = benchmark_detection()

    print("[+] Benchmarking ingestion pipeline")

    pipeline = benchmark_pipeline()

    print("[+] Evaluating remediation effectiveness")

    remediation = evaluate_remediation()

    report = {
        "project": "AegisSOC",
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "environment": {
            "os": platform.system(),
            "python": platform.python_version(),
            "processor": platform.processor()
        },
        "detection_accuracy": detection,
        "detection_throughput": throughput,
        "pipeline_performance": pipeline,
        "remediation_effectiveness": remediation,
        "limitations": [
            "Synthetic evaluation dataset",
            "Limited detection scenarios",
            "No production security telemetry",
            "Results depend on hardware",
            "No independent ground-truth dataset"
        ]
    }

    Path("reports").mkdir(
        exist_ok=True
    )

    Path(
        "reports/evaluation_report.json"
    ).write_text(
        json.dumps(report, indent=4),
        encoding="utf-8"
    )

    return report


if __name__ == "__main__":

    print(
        json.dumps(
            run_evaluation(),
            indent=4
        )
    )