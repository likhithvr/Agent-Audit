#one command to run the reviewers and save results, including partial failures
import argparse
import json
import platform
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel

from agentaudit.redaction import hide_text
from agentaudit.workflow import review_files, run_review

TOOLS = {
    "security": ("bandit", "semgrep"), "maintainability": ("ruff",),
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
        return hide_text(value, set())
    return value


def reviewer_status(results):
    if not results or all(result.status == "failed" for result in results):
        return "failed"
    return "partial" if any(result.status == "failed" for result in results) else "complete"


def overall_status(status, aggregation_status):
    if status == "failed":
        return "failed"
    return "complete" if status == "complete" and aggregation_status == "completed" else "partial"


def aggregate_callback(aggregate, root, run_time, use_ai):
    if aggregate is None:
        return None
    expected = [(reviewer, tool) for reviewer, tools in TOOLS.items()
                for tool in (*tools, "llm") if use_ai or tool != "llm"]
    return lambda results: aggregate(
        results, expected_tools=expected, reviewed_target=root, run_time=run_time)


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


def main(argv=None):
    parser = argparse.ArgumentParser(prog="agentaudit", description="Run code review on selected Python files.")
    parser.add_argument("project", help="project directory")
    parser.add_argument("files", nargs="+", help="Python files relative to the project")
    parser.add_argument("--trusted-tests", action="store_true", help="allow pytest to execute trusted sample code")
    parser.add_argument("--tools-only", action="store_true", help="run tools without any AI calls")
    parser.add_argument("--output", help="new JSON file; defaults to reports/review-<run id>.json")
    args = parser.parse_args(argv)
    try:
        root, files = review_files(args.project, args.files)
        aggregate, formatter = load_aggregator()
    except (ValueError, ImportError) as problem:
        parser.error(str(problem))

    run_id = uuid.uuid4().hex
    run_time = datetime.now(timezone.utc).isoformat()
    metadata = {
        "run_id": run_id, "started_at": run_time, "project": root, "files": files,
        "mode": "tools-only" if args.tools_only else "tools-and-ai",
        "trusted_tests": args.trusted_tests, "python": platform.python_version(),
    }
    output = Path(args.output or f"reports/review-{run_id}.json").resolve()
    if output.suffix != ".json":
        parser.error("the output must be a new .json file")
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        #reserve the destination before running tools or paying for ai calls
        destination = output.open("x", encoding="utf-8")
    except OSError as problem:
        parser.error(f"cannot create output file: {problem}")

    callback = aggregate_callback(aggregate, root, run_time, not args.tools_only)
    with destination:
        record = execute(root, files, args, callback, metadata)
        text = render_report(record, formatter)
        try:
            json.dump(export_data(record), destination, indent=2)
        except OSError as problem:
            parser.exit(1, f"could not save results: {problem}\n")
    print(text)
    print(f"\nSaved: {output}")
    return 0 if record["status"] == "complete" else 1
