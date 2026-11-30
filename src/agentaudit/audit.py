#local hash-linked audit history; human decisions never rewrite the reviewed report
import argparse
import fcntl
import hashlib
import json
import os
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from agentaudit.redaction import hide_text


def event_hash(event):
    payload = {key: value for key, value in event.items() if key != "event_hash"}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=False).encode()).hexdigest()


@contextmanager
def locked_log(path):
    path = Path(path)
    if path.suffix != ".jsonl":
        raise ValueError("audit history must use a .jsonl file")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+", encoding="utf-8") as file:
        deadline = time.monotonic() + 5
        while True:
            try:
                fcntl.flock(file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise ValueError("audit history is busy; try again") from None
                time.sleep(0.05)
        try:
            yield file
        finally:
            fcntl.flock(file.fileno(), fcntl.LOCK_UN)


def read_events(file):
    file.seek(0)
    events, previous = [], None
    for number, line in enumerate(file, 1):
        try:
            event = json.loads(line)
        except ValueError as problem:
            raise ValueError(f"invalid audit entry {number}") from problem
        if (not isinstance(event, dict) or not line.endswith("\n")
                or event.get("version") != 1 or type(event.get("sequence")) is not int
                or event.get("event") not in ("review_completed", "human_decision")
                or event.get("sequence") != number or event.get("previous_hash") != previous
                or event.get("event_hash") != event_hash(event)):
            raise ValueError(f"audit hash or sequence check failed at entry {number}")
        previous = event["event_hash"]
        events.append(event)
    return events


def read_history(path):
    with locked_log(path) as file:
        return read_events(file)


def append_event(file, events, data):
    event = {
        **data, "version": 1, "sequence": len(events) + 1,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "previous_hash": events[-1]["event_hash"] if events else None,
    }
    event["event_hash"] = event_hash(event)
    file.seek(0, os.SEEK_END)
    file.write(json.dumps(event, sort_keys=True, ensure_ascii=False) + "\n")
    file.flush()
    os.fsync(file.fileno())
    return event


def report_identity(path):
    path = Path(path).resolve()
    content = path.read_bytes()
    report = json.loads(content)
    if not isinstance(report, dict) or not isinstance(report.get("metadata"), dict):
        raise ValueError("report has no valid run metadata")
    run_id = report["metadata"].get("run_id")
    if not isinstance(run_id, str) or not run_id.strip() or report.get("status") not in ("complete", "partial", "failed"):
        raise ValueError("report has no valid run ID or status")
    revision = report["metadata"].get("revision") or {}
    if not isinstance(revision, dict):
        raise ValueError("report has invalid revision metadata")
    return {
        "run_id": run_id, "report": str(path), "report_sha256": hashlib.sha256(content).hexdigest(),
        "status": report["status"], "commit": revision.get("commit"),
    }


def record_run(report, audit):
    identity = report_identity(report)
    with locked_log(audit) as file:
        events = read_events(file)
        existing = [e for e in events if e.get("run_id") == identity["run_id"] and e.get("event") == "review_completed"]
        if existing:
            if all(existing[-1].get(key) == value for key, value in identity.items()):
                return existing[-1]
            raise ValueError("run ID already belongs to a different report")
        return append_event(file, events, {**identity, "event": "review_completed"})


def record_decision(report, audit, decision, reviewer, reason, *, allow_partial=False):
    if decision not in ("approve", "reject") or not reviewer.strip() or not reason.strip():
        raise ValueError("a decision requires approve/reject, a reviewer name and a reason")
    identity = report_identity(report)
    if decision == "approve" and identity["status"] != "complete" and not allow_partial:
        raise ValueError("cannot approve an incomplete review without --allow-partial and a reason")
    with locked_log(audit) as file:
        events = read_events(file)
        matches = [e for e in events if e.get("event") == "review_completed"
                   and all(e.get(key) == value for key, value in identity.items())]
        if not matches:
            raise ValueError("no logged review matches this report; it may have changed")
        if any(e.get("event") == "human_decision" and e.get("run_id") == identity["run_id"] for e in events):
            raise ValueError("this run already has a human decision; review again for a new decision")
        return append_event(file, events, {
            **identity, "event": "human_decision", "decision": decision,
            "reviewer": hide_text(reviewer.strip(), set()), "reason": hide_text(reason.strip(), set()),
            "allow_partial": allow_partial,
        })


def main(argv=None):
    parser = argparse.ArgumentParser(prog="agentaudit", description="Read audit history or record a human decision.")
    actions = parser.add_subparsers(dest="action", required=True)
    decide = actions.add_parser("decide", help="record a human decision for a saved report")
    decide.add_argument("report")
    decide.add_argument("--decision", choices=("approve", "reject"), required=True)
    decide.add_argument("--reviewer", required=True)
    decide.add_argument("--reason", required=True)
    decide.add_argument("--allow-partial", action="store_true", help="explicitly approve despite an incomplete run")
    decide.add_argument("--audit", help="defaults to audit.jsonl beside the report")
    history = actions.add_parser("history", help="verify and print local audit history")
    history.add_argument("--audit", default="reports/audit.jsonl")
    args = parser.parse_args(argv)
    try:
        if args.action == "history":
            events = read_history(args.audit)
            print(f"Verified {len(events)} audit events")
            for event in events:
                print(json.dumps(event, ensure_ascii=False, sort_keys=True))
        else:
            audit = args.audit or str(Path(args.report).resolve().parent / "audit.jsonl")
            event = record_decision(args.report, audit, args.decision, args.reviewer, args.reason,
                                    allow_partial=args.allow_partial)
            print(json.dumps(event, ensure_ascii=False, sort_keys=True))
    except (OSError, ValueError) as problem:
        parser.error(hide_text(str(problem), set()))
    return 0
