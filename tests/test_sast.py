import json
import subprocess
from pathlib import Path

import pytest

from aegis.scanner import PROJECT_ROOT
from aegis.sast import (
    scan_source_code,
    extract_sast_findings,
    generate_sast_report
)


SAMPLE_ISSUE = {
    "test_id": "B603",
    "issue_text": "Subprocess security warning",
    "issue_severity": "LOW",
    "issue_confidence": "HIGH",
    "filename": "scanner.py",
    "line_number": 64,
    "issue_cwe": {"id": 78}
}


def mock_bandit(monkeypatch, report, exit_code=1):

    def mock_run(command, **kwargs):

        assert kwargs["shell"] is False
        assert kwargs["timeout"] == 300

        output = Path(command[command.index("-o") + 1])

        output.write_text(
            json.dumps(report),
            encoding="utf-8"
        )

        return subprocess.CompletedProcess(
            command,
            exit_code,
            stdout="",
            stderr=""
        )

    monkeypatch.setattr(
        "aegis.sast.subprocess.run",
        mock_run
    )


def test_unauthorised_scan(tmp_path):

    with pytest.raises(PermissionError):
        scan_source_code(tmp_path)


def test_successful_scan(monkeypatch):

    mock_bandit(
        monkeypatch,
        {"errors": [], "results": [SAMPLE_ISSUE]}
    )

    report = scan_source_code(PROJECT_ROOT)

    assert len(report["results"]) == 1


def test_clean_scan(monkeypatch):

    mock_bandit(
        monkeypatch,
        {"errors": [], "results": []},
        exit_code=0
    )

    report = generate_sast_report(PROJECT_ROOT)

    assert report["total_findings"] == 0


def test_finding_normalisation():

    findings = extract_sast_findings({
        "results": [SAMPLE_ISSUE]
    })

    assert findings[0]["finding_id"] == "B603"
    assert findings[0]["severity"] == "LOW"
    assert findings[0]["cwe"] == 78
    assert findings[0]["scanner"] == "Bandit"


def test_severity_classification(monkeypatch):

    mock_bandit(
        monkeypatch,
        {"errors": [], "results": [SAMPLE_ISSUE]}
    )

    report = generate_sast_report(PROJECT_ROOT)

    assert report["total_findings"] == 1
    assert report["severity_counts"]["LOW"] == 1
    assert report["severity_counts"]["HIGH"] == 0


def test_human_review_required(monkeypatch):

    mock_bandit(
        monkeypatch,
        {"errors": [], "results": [SAMPLE_ISSUE]}
    )

    report = generate_sast_report(PROJECT_ROOT)

    assert report["human_review_required"] is True


def test_scanner_report_errors(monkeypatch):

    mock_bandit(
        monkeypatch,
        {"errors": [{"reason": "Scan failed"}], "results": []}
    )

    with pytest.raises(RuntimeError):
        scan_source_code(PROJECT_ROOT)


def test_scanner_execution_failure(monkeypatch):

    mock_bandit(
        monkeypatch,
        {"results": []},
        exit_code=2
    )

    with pytest.raises(RuntimeError):
        scan_source_code(PROJECT_ROOT)


def test_scanner_timeout(monkeypatch):

    def mock_timeout(*args, **kwargs):

        raise subprocess.TimeoutExpired(
            cmd="bandit",
            timeout=300
        )

    monkeypatch.setattr(
        "aegis.sast.subprocess.run",
        mock_timeout
    )

    with pytest.raises(RuntimeError):
        scan_source_code(PROJECT_ROOT)


def test_missing_results(monkeypatch):

    mock_bandit(
        monkeypatch,
        {"errors": []}
    )

    with pytest.raises(RuntimeError):
        scan_source_code(PROJECT_ROOT)