import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from agentaudit import cli
from agentaudit.findings import Finding, ReviewResult


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "bank"
    root.mkdir()
    (root / "bank.py").write_text("def balance(amount):\n    return amount\n")
    return root


def results():
    return [ReviewResult(reviewer="security", tool="bandit", status="completed")]


@pytest.fixture
def run(monkeypatch):
    calls = []

    def review(project, files, **kwargs):
        calls.append((project, files, kwargs))
        kwargs["log"]({"reviewer": "security", "input_tokens": 10, "output_tokens": 5})
        return {"results": results(), "report": {"groups": []}}

    monkeypatch.setattr(cli, "run_review", review)
    monkeypatch.setattr(cli, "load_aggregator", lambda: (lambda r, **kw: {}, lambda r: "Aggregated report"))
    return calls


def test_command_saves_results_and_routes_options(project, tmp_path, run, capsys):
    output = tmp_path / "reports" / "run.json"
    code = cli.main([str(project), "bank.py", "--trusted-tests", "--tools-only", "--output", str(output)])
    assert code == 0
    assert run[0][2]["trusted_tests"] is True
    assert run[0][2]["use_ai"] is False
    saved = json.loads(output.read_text())
    assert saved["status"] == "complete"
    assert saved["metadata"]["mode"] == "tools-only"
    assert saved["results"][0]["tool"] == "bandit"
    assert saved["ai_usage"][0]["input_tokens"] == 10
    assert saved["metadata"]["elapsed_seconds"] >= 0
    assert "Saved:" in capsys.readouterr().out


def test_ai_default_does_not_enable_test_execution(project, tmp_path, run):
    cli.main([str(project), "bank.py", "--output", str(tmp_path / "run.json")])
    assert run[0][2]["use_ai"] is True
    assert run[0][2]["trusted_tests"] is False


def test_existing_output_is_not_overwritten_or_scanned(project, tmp_path, run):
    output = tmp_path / "run.json"
    output.write_text("keep this")
    with pytest.raises(SystemExit) as stopped:
        cli.main([str(project), "bank.py", "--output", str(output)])
    assert stopped.value.code == 2
    assert run == []
    assert output.read_text() == "keep this"


def test_invalid_target_is_rejected_before_running(project, tmp_path, run):
    with pytest.raises(SystemExit) as stopped:
        cli.main([str(project), "../outside.py", "--output", str(tmp_path / "run.json")])
    assert stopped.value.code == 2 and run == []


def test_bad_output_parent_is_checked_before_running(project, tmp_path, run):
    blocker = tmp_path / "file"
    blocker.write_text("not a folder")
    with pytest.raises(SystemExit):
        cli.main([str(project), "bank.py", "--output", str(blocker / "run.json")])
    assert run == []


def test_missing_aggregator_saves_partial_results(project, tmp_path, run, monkeypatch, capsys):
    monkeypatch.setattr(cli, "load_aggregator", lambda: (None, None))
    output = tmp_path / "run.json"
    assert cli.main([str(project), "bank.py", "--output", str(output)]) == 1
    saved = json.loads(output.read_text())
    assert saved["status"] == "partial"
    assert saved["reviewer_status"] == "complete"
    assert saved["aggregation_status"] == "not_available"
    assert saved["results"]
    assert "not_available" in capsys.readouterr().out


def test_failed_reviewer_is_saved_with_nonzero_exit(project, tmp_path, monkeypatch, run):
    failed = ReviewResult(reviewer="security", tool="semgrep", status="failed", error="timeout")
    monkeypatch.setattr(cli, "run_review", lambda *a, **kw: {"results": results() + [failed]})
    output = tmp_path / "run.json"
    assert cli.main([str(project), "bank.py", "--output", str(output)]) == 1
    saved = json.loads(output.read_text())
    assert saved["reviewer_status"] == "partial"
    assert saved["results"][-1]["error"] == "timeout"


def test_exports_hide_url_passwords_and_leave_out_raw_data(project, tmp_path, monkeypatch, run, capsys):
    secret = "FAKE-url-password"
    finding = Finding(reviewer="security", tool="bandit", rule_id="B1", severity="high",
                      message=f"postgres://demo:{secret}@localhost/db", file="bank.py",
                      raw={"unrecognized": "private raw output"})
    item = results()[0].model_copy(update={"findings": (finding,)})
    monkeypatch.setattr(cli, "run_review", lambda *a, **kw: {"results": [item]})
    output = tmp_path / "run.json"
    cli.main([str(project), "bank.py", "--output", str(output)])
    assert secret not in output.read_text() + capsys.readouterr().out
    assert "raw" not in json.loads(output.read_text())["results"][0]["findings"][0]


def test_broken_aggregator_keeps_results(project, tmp_path, monkeypatch, run):
    monkeypatch.setattr(cli, "run_review", lambda *a, **kw: {
        "results": results(), "aggregation_error": "aggregation crashed"})
    output = tmp_path / "run.json"
    assert cli.main([str(project), "bank.py", "--output", str(output)]) == 1
    saved = json.loads(output.read_text())
    assert saved["results"] and saved["aggregation_status"] == "failed"


def test_unexpected_workflow_error_is_saved(project, tmp_path, monkeypatch, run):
    def crash(*args, **kwargs):
        raise RuntimeError('password="FAKE-error-secret"')

    monkeypatch.setattr(cli, "run_review", crash)
    output = tmp_path / "run.json"
    assert cli.main([str(project), "bank.py", "--output", str(output)]) == 1
    saved = json.loads(output.read_text())
    assert saved["status"] == "failed"
    assert "FAKE-error-secret" not in output.read_text()


def test_formatting_failure_preserves_saved_results(project, tmp_path, monkeypatch, run):
    def crash(report):
        raise RuntimeError("report formatter broke")

    monkeypatch.setattr(cli, "load_aggregator", lambda: (lambda r, **kw: {}, crash))
    output = tmp_path / "run.json"
    assert cli.main([str(project), "bank.py", "--output", str(output)]) == 1
    saved = json.loads(output.read_text())
    assert saved["results"] and saved["aggregation_status"] == "failed"


def test_all_failed_reviewers_have_failed_overall_status(project, tmp_path, monkeypatch, run):
    failed = ReviewResult(reviewer="security", tool="bandit", status="failed", error="scanner failed")
    monkeypatch.setattr(cli, "run_review", lambda *a, **kw: {"results": [failed]})
    output = tmp_path / "run.json"
    assert cli.main([str(project), "bank.py", "--output", str(output)]) == 1
    assert json.loads(output.read_text())["status"] == "failed"


def test_python_module_entry_point_shows_help():
    env = {**os.environ, "PYTHONPATH": str(Path(cli.__file__).resolve().parents[1])}
    result = subprocess.run([sys.executable, "-m", "agentaudit", "--help"],
                            capture_output=True, text=True, env=env, timeout=15)
    assert result.returncode == 0
    assert "--trusted-tests" in result.stdout and "--tools-only" in result.stdout
