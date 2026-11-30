import json
import subprocess
from pathlib import Path

import pytest

from agentaudit import test_runner
from agentaudit.test_reviewer import get_source_evidence, review_tests
from agentaudit.review_aggregator import aggregate_reviews

FAKE = "fake-coverage-connection-749"


def project(tmp_path, body="assert get_value(True) == 'public'", *, formfeed=False):
    prefix = "\f\n" if formfeed else ""
    (tmp_path / "app.py").write_text(prefix + (
        "def get_value(enabled):\n"
        "    if enabled:\n"
        "        return 'public'\n"
        "    return 'missing'\n"), encoding="utf-8")
    (tmp_path / "test_app.py").write_text(
        "import pytest\nfrom app import get_value\n\n"
        "def test_value():\n" + "\n".join("    " + line for line in body.split("\n")) + "\n",
        encoding="utf-8")
    return tmp_path


def invalid_payload(kind):
    report = {
        "totals": {"percent_covered": 50.0},
        "files": {"app.py": {"summary": {"percent_covered": 50.0},
                             "missing_lines": [4], "missing_branches": []}}}
    mutations = {
        "files-list": (("files",), []),
        "bad-lines": (("files", "app.py", "missing_lines"), "4"),
        "negative-line": (("files", "app.py", "missing_lines"), [-1]),
        "bad-branches": (("files", "app.py", "missing_branches"), [[2]]),
        "bad-percent": (("files", "app.py", "summary", "percent_covered"), "not measured"),
        "nan-percent": (("totals", "percent_covered"), float("nan")),
    }
    path, value = mutations[kind]
    target = report
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return report


def broken_report(monkeypatch, kind):
    real_run = subprocess.run

    def run(command, **kwargs):
        if "json" not in command:
            return real_run(command, **kwargs)
        address = f"postgres://demo:{FAKE}@db.example/payments"
        if kind == "timeout":
            raise subprocess.TimeoutExpired(command, 30)
        if kind == "start":
            raise OSError(f"Cannot start coverage for {address}")
        if kind == "nonzero":
            return subprocess.CompletedProcess(command, 2, "", f"Cannot report for {address}")
        destination = Path(command[command.index("-o") + 1])
        if kind == "bad-json":
            destination.write_text("{broken", encoding="utf-8")
        elif kind != "missing":
            destination.write_text(json.dumps(invalid_payload(kind)), encoding="utf-8")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(test_runner.subprocess, "run", run)


@pytest.mark.parametrize("kind", [
    "timeout", "start", "nonzero", "bad-json", "missing", "files-list", "bad-lines",
    "negative-line", "bad-branches", "bad-percent", "nan-percent",
])
def test_completed_pytest_results_survive_unusable_coverage_reports(tmp_path, monkeypatch, kind):
    project(tmp_path)
    broken_report(monkeypatch, kind)

    result = test_runner.run_tests(tmp_path)

    assert result["status"] == "passed" and result["exit_code"] == 0
    assert "1 passed" in result["stdout"]
    assert result["passed_tests"] == 1 and result["skipped_tests"] == 0
    assert result["coverage_percent"] is None and result["files"] == {}
    assert result["coverage_error"] and FAKE not in result["coverage_error"]


@pytest.mark.parametrize("body, rule", [
    ("assert get_value(True) == 'wrong'", "TEST_FAILURE"),
    ("pytest.skip('not ready')", "ALL_TESTS_SKIPPED"),
])
def test_coverage_timeout_preserves_pytest_failure_or_skip_findings(tmp_path, monkeypatch, body, rule):
    project(tmp_path, body)
    broken_report(monkeypatch, "timeout")

    pytest_result, coverage_result = review_tests(tmp_path)

    assert pytest_result.status == "completed"
    assert rule in {finding.rule_id for finding in pytest_result.findings}
    assert coverage_result.status == "failed" and "TimeoutExpired" in coverage_result.error
    report = aggregate_reviews([pytest_result, coverage_result])
    assert report["review_status"] == "partial"
    assert [(item["reviewer"], item["tool"]) for item in report["failed_tools"]] == [("testing", "coverage")]
    assert rule in {finding.rule_id for finding in report["findings"]}


def test_nonzero_coverage_exit_preserves_skip_counts(tmp_path, monkeypatch):
    project(tmp_path, "pytest.skip('not ready')")
    broken_report(monkeypatch, "nonzero")

    pytest_result, coverage_result = review_tests(tmp_path)

    assert pytest_result.status == "completed"
    assert pytest_result.findings[0].rule_id == "ALL_TESTS_SKIPPED"
    assert coverage_result.status == "failed"


def test_undecodable_test_output_does_not_discard_real_results(tmp_path):
    project(tmp_path, "import os\nos.write(1, b'\\xff\\n')\nassert get_value(True) == 'public'")
    (tmp_path / "pytest.ini").write_text("[pytest]\naddopts = -s\n", encoding="utf-8")

    result = test_runner.run_tests(tmp_path)

    assert result["status"] == "passed" and result["coverage_error"] is None
    assert result["passed_tests"] == 1 and "\ufffd" in result["stdout"]


def test_formfeed_evidence_uses_python_line_numbers(tmp_path):
    project(tmp_path, formfeed=True)
    assert get_source_evidence(tmp_path, "app.py", [5]) == "5:     return 'missing'"

    pytest_result, coverage_result = review_tests(tmp_path)

    assert pytest_result.status == coverage_result.status == "completed"
    finding, = coverage_result.findings
    assert "5:     return 'missing'" in finding.evidence
    assert "5:         return 'public'" not in finding.evidence
