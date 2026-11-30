#one command to run the reviewers and save results, including partial failures
import argparse
import hashlib
import json
import os
import platform
import sys
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel

from agentaudit.audit import read_history, record_run
from agentaudit.git_runner import revision_snapshot
from agentaudit.redaction import hide_text, redact_secrets
from agentaudit.workflow import review_files, run_review

TOOLS = {
    "security": ("bandit", "semgrep", "finance-check"), "maintainability": ("ruff",),
    "testing": ("pytest", "coverage"), "performance": ("ruff", "loop-check"),
}


def load_aggregator():
    try:
        from agentaudit.review_aggregator import aggregate_reviews, format_report
    except ModuleNotFoundError as problem:
        if problem.name != "agentaudit.review_aggregator":
            raise
        return None, None
    return aggregate_reviews, format_report


def export_data(value):
    #raw scanner payloads stay internal; common secrets are hidden in all exports
    if isinstance(value, BaseModel):
        return export_data(value.model_dump(mode="json"))
    if isinstance(value, dict):
        return {str(key): export_data(item) for key, item in value.items() if key != "raw"}
    if isinstance(value, (list, tuple)):
        return [export_data(item) for item in value]
    if isinstance(value, str):
        return redact_secrets(hide_text(value, set()))
    return value


def reviewer_status(results):
    if not results or all(result.status == "failed" for result in results):
        return "failed"
    return "partial" if any(result.status == "failed" for result in results) else "complete"


def overall_status(status, aggregation_status):
    if status == "failed":
        return "failed"
    return "complete" if status == "complete" and aggregation_status == "completed" else "partial"


def aggregate_callback(aggregate, root, run_time, use_ai, commit_sha=None):
    if aggregate is None:
        return None
    expected = [(reviewer, tool) for reviewer, tools in TOOLS.items()
                for tool in (*tools, "llm") if use_ai or tool != "llm"]
    return lambda results: aggregate(
        results, expected_tools=expected, reviewed_target=root, run_time=run_time, commit_sha=commit_sha)


def execute(root, files, args, aggregate, metadata):
    usage = []
    start = time.perf_counter()
    try:
        state = run_review(
            root, files, trusted_tests=args.trusted_tests, use_ai=not args.tools_only,
            aggregate=aggregate, log=usage.append)
    except Exception as problem:
        state = {"results": [], "execution_error": f"{type(problem).__name__}: {problem}"}
    status = reviewer_status(state["results"])
    aggregation_status = "not_available"
    if state.get("aggregation_error"):
        aggregation_status = "failed"
    elif aggregate is not None and "report" in state:
        aggregation_status = "completed"
    return {
        "metadata": {**metadata, "elapsed_seconds": time.perf_counter() - start},
        "status": overall_status(status, aggregation_status),
        "reviewer_status": status, "aggregation_status": aggregation_status,
        "results": state["results"], "report": state.get("report"),
        "aggregation_error": state.get("aggregation_error"),
        "execution_error": state.get("execution_error"), "ai_usage": usage,
        "decision": "waiting for human review",
    }


def summary(record):
    lines = [
        "AgentAudit review run", f"Status: {record['status'].upper()}",
        f"Reviewer status: {record['reviewer_status'].upper()}",
        f"Aggregation: {record['aggregation_status']}",
        f"Mode: {record['metadata']['mode']}", f"Decision: {record['decision']}", "",
    ]
    for result in record["results"]:
        lines.append(f"- {result['reviewer']}/{result['tool']}: {result['status']} "
                     f"({len(result['findings'])} findings)")
        if result["error"]:
            lines.append("  Error: " + json.dumps(result["error"], ensure_ascii=False))
        for finding in result["findings"]:
            lines.append(f"  [{finding['severity'].upper()}] " +
                         json.dumps(finding["message"], ensure_ascii=False))
    for name in ("aggregation_error", "execution_error"):
        if record.get(name):
            lines.append(f"{name}: " + json.dumps(record[name], ensure_ascii=False))
    return "\n".join(lines)


def render_report(record, formatter):
    if record["aggregation_status"] == "completed" and formatter is not None:
        try:
            return hide_text(formatter(record["report"]), set())
        except Exception as problem:
            record["aggregation_status"] = "failed"
            record["aggregation_error"] = hide_text(f"{type(problem).__name__}: {problem}", set())
            record["status"] = overall_status(record["reviewer_status"], "failed")
    return summary(export_data(record))


@contextmanager
def review_input(args):
    if args.base and not args.commit:
        raise ValueError("--base requires --commit")
    if args.commit:
        with revision_snapshot(args.project, args.commit, args.base, args.files) as snapshot:
            root, files = review_files(snapshot["root"], snapshot["files"])
            yield root, files, snapshot["revision"]
    else:
        root, files = review_files(args.project, args.files)
        yield root, files, None


def input_hashes(root, files):
    return {Path(file).relative_to(root).as_posix(): hashlib.sha256(Path(file).read_bytes()).hexdigest()
            for file in files}


def scope_warning(record, root, revision):
    manifest = revision["snapshot_sha256"] if revision else record["metadata"]["input_sha256"]
    changed = []
    for name, expected in manifest.items():
        try:
            actual = hashlib.sha256((Path(root) / name).read_bytes()).hexdigest()
        except OSError:
            actual = None
        if actual != expected:
            changed.append(name)
    record["metadata"]["inputs_changed_during_review"] = changed
    warnings = ["Input files changed during review: " + ", ".join(changed)] if changed else []
    if revision:
        skipped = revision["unreviewed_python_files"] + revision["deleted_python_files"]
        if skipped:
            warnings.append("Python changes need manual review: " + ", ".join(skipped))
    if warnings:
        record["metadata"]["scope_warning"] = "; ".join(warnings)
        if record["status"] == "complete":
            record["status"] = "partial"
        if isinstance(record.get("report"), dict) and record["report"].get("review_status") == "complete":
            record["report"]["review_status"] = "partial"


def snapshot_labels(value, root, revision):
    if revision is None:
        return value
    if isinstance(value, dict):
        return {key: snapshot_labels(item, root, revision) for key, item in value.items()}
    if isinstance(value, list):
        return [snapshot_labels(item, root, revision) for item in value]
    if isinstance(value, str):
        label = f"{revision['repository']}@{revision['commit'][:12]}"
        #macos may print either /var or its resolved /private/var alias
        aliases = {str(Path(root)), str(Path(root).resolve())}
        if str(root).startswith(("/private/var/", "/private/tmp/")):
            aliases.add(str(root)[len("/private"):])
        for alias in sorted(aliases, key=len, reverse=True):
            value = value.replace(alias, label)
    return value


def run_selected(args, root, files, revision, parser):
    aggregate, formatter = load_aggregator()

    run_id = uuid.uuid4().hex
    run_time = datetime.now(timezone.utc).isoformat()
    metadata = {
        "run_id": run_id, "started_at": run_time, "project": root, "files": files,
        "mode": "tools-only" if args.tools_only else "tools-and-ai",
        "trusted_tests": args.trusted_tests, "python": platform.python_version(),
        "revision": revision, "input_sha256": input_hashes(root, files),
    }
    output = Path(args.output or f"reports/review-{run_id}.json").resolve()
    if output.suffix != ".json":
        parser.error("the output must be a new .json file")
    audit = Path(args.audit).resolve() if args.audit else output.parent / "audit.jsonl"
    if output.exists() or output.is_symlink():
        parser.error("the output file already exists; choose a new filename")
    read_history(audit)
    metadata["audit_file"] = str(audit)
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        #reserve the destination before running tools or paying for ai calls
        destination = output.open("x", encoding="utf-8")
    except OSError as problem:
        parser.error(f"cannot create output file: {problem}")

    callback = aggregate_callback(aggregate, root, run_time, not args.tools_only,
                                  revision["commit"] if revision else None)
    with destination:
        record = execute(root, files, args, callback, metadata)
        scope_warning(record, root, revision)
        text = render_report(record, formatter)
        if record["metadata"].get("scope_warning"):
            text += "\nScope warning: " + json.dumps(record["metadata"]["scope_warning"], ensure_ascii=False)
        text = snapshot_labels(text, root, revision)
        try:
            json.dump(snapshot_labels(export_data(record), root, revision), destination, indent=2)
            destination.flush()
            os.fsync(destination.fileno())
        except OSError as problem:
            parser.exit(1, f"could not save results: {problem}\n")
    print(text)
    print(f"\nSaved: {output}")
    try:
        record_run(output, audit)
    except (OSError, ValueError) as problem:
        print("Audit error (report is saved): " + hide_text(str(problem), set()), file=sys.stderr)
        return 1
    print(f"Audit: {audit}")
    return 0 if record["status"] == "complete" else 1


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv and argv[0] in ("decide", "history"):
        from agentaudit.audit import main as audit_main
        return audit_main(argv)
    parser = argparse.ArgumentParser(
        prog="agentaudit", description="Review Python files or an immutable Git commit.",
        epilog="Use agentaudit decide --help or agentaudit history --help for human review and audit history.")
    parser.add_argument("project", help="project directory; repository root for commit reviews")
    parser.add_argument("files", nargs="*", help="Python files; defaults to changed files with --base")
    parser.add_argument("--commit", help="review a snapshot of this Git commit instead of working files")
    parser.add_argument("--base", help="compare this commit with --commit; otherwise review all Python files")
    parser.add_argument("--trusted-tests", action="store_true", help="allow pytest to execute trusted sample code")
    parser.add_argument("--tools-only", action="store_true", help="run tools without any AI calls")
    parser.add_argument("--output", help="new JSON file; defaults to reports/review-<run id>.json")
    parser.add_argument("--audit", help="audit .jsonl file; defaults beside the output file")
    args = parser.parse_args(argv)
    try:
        with review_input(args) as (root, files, revision):
            return run_selected(args, root, files, revision, parser)
    except (OSError, ValueError, ImportError) as problem:
        parser.error(hide_text(str(problem), set()))
