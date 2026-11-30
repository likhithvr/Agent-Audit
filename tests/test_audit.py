import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from agentaudit.audit import read_history, record_decision, record_run


def report(tmp_path, run_id="run-1", status="complete"):
    path = tmp_path / f"{run_id}.json"
    path.write_text(json.dumps({
        "metadata": {"run_id": run_id, "revision": {"commit": "a" * 40}},
        "status": status, "decision": "waiting for human review", "results": []}))
    return path


def test_run_does_not_approve_itself_and_human_decision_is_appended(tmp_path):
    path, log = report(tmp_path), tmp_path / "audit.jsonl"
    original = path.read_bytes()
    first = record_run(path, log)
    assert first["event"] == "review_completed" and "decision" not in first
    decision = record_decision(path, log, "approve", "Likhith", "Reviewed the evidence")
    events = read_history(log)
    assert len(events) == 2
    assert decision["decision"] == "approve" and decision["reviewer"] == "Likhith"
    assert events[1]["previous_hash"] == events[0]["event_hash"]
    assert decision["report_sha256"] == first["report_sha256"]
    assert path.read_bytes() == original


def test_modified_report_cannot_be_approved(tmp_path):
    path, log = report(tmp_path), tmp_path / "audit.jsonl"
    record_run(path, log)
    path.write_text(path.read_text() + " ")
    with pytest.raises(ValueError, match="match|changed"):
        record_decision(path, log, "approve", "Likhith", "Reviewed")


def test_partial_approval_needs_explicit_override(tmp_path):
    path, log = report(tmp_path, status="partial"), tmp_path / "audit.jsonl"
    record_run(path, log)
    with pytest.raises(ValueError, match="incomplete|partial"):
        record_decision(path, log, "approve", "Likhith", "Reviewed")
    event = record_decision(path, log, "approve", "Likhith", "Manually checked the failed stage", allow_partial=True)
    assert event["allow_partial"] is True


def test_rejecting_partial_run_is_allowed(tmp_path):
    path, log = report(tmp_path, status="partial"), tmp_path / "audit.jsonl"
    record_run(path, log)
    assert record_decision(path, log, "reject", "Likhith", "Rerun failed tools")["decision"] == "reject"


def test_duplicate_decision_is_rejected(tmp_path):
    path, log = report(tmp_path), tmp_path / "audit.jsonl"
    record_run(path, log)
    record_decision(path, log, "reject", "Likhith", "Fix first")
    with pytest.raises(ValueError, match="already"):
        record_decision(path, log, "approve", "Likhith", "Changed my mind")
    assert len(read_history(log)) == 2


def test_changed_audit_entry_is_detected(tmp_path):
    path, log = report(tmp_path), tmp_path / "audit.jsonl"
    record_run(path, log)
    data = json.loads(log.read_text())
    data["status"] = "failed"
    log.write_text(json.dumps(data) + "\n")
    with pytest.raises(ValueError, match="audit|hash"):
        read_history(log)
    with pytest.raises(ValueError):
        record_decision(path, log, "approve", "Likhith", "Reviewed")


@pytest.mark.parametrize("reviewer, reason", [("", "reviewed"), ("Likhith", " ")])
def test_decision_requires_name_and_reason(tmp_path, reviewer, reason):
    path, log = report(tmp_path), tmp_path / "audit.jsonl"
    record_run(path, log)
    with pytest.raises(ValueError):
        record_decision(path, log, "approve", reviewer, reason)


def test_decision_requires_logged_review(tmp_path):
    with pytest.raises(ValueError, match="logged|match"):
        record_decision(report(tmp_path), tmp_path / "audit.jsonl", "approve", "Likhith", "Reviewed")


def test_concurrent_records_keep_valid_sequence(tmp_path):
    paths = [report(tmp_path, f"run-{n}") for n in range(8)]
    log = tmp_path / "audit.jsonl"
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda path: record_run(path, log), paths))
    events = read_history(log)
    assert len(events) == 8
    assert [event["sequence"] for event in events] == list(range(1, 9))


def test_truncated_history_cannot_be_silently_extended(tmp_path):
    path, log = report(tmp_path), tmp_path / "audit.jsonl"
    record_run(path, log)
    log.write_text(log.read_text()[:-1])
    with pytest.raises(ValueError, match="audit"):
        record_run(report(tmp_path, "run-2"), log)
