"""Resumable, source-only comparison on a frozen, labeled synthetic corpus."""
import argparse
import fcntl
import hashlib
import importlib.metadata
import json
import math
import os
import re
import statistics
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from agentaudit.agent_baseline import review_source
from agentaudit.ai_step import code_to_send
from agentaudit.findings import ReviewResult
from agentaudit.gemini_runner import DEFAULT_MODEL, ModelAnswer, ask_gemini, setting
from agentaudit.maintainability_reviewer import review_maintainability
from agentaudit.performance_reviewer import review_performance
from agentaudit.redaction import hide_text
from agentaudit.review_aggregator import aggregate_reviews, export_report_json
from agentaudit.scanner_comparison import (
    CATEGORIES, LINE_SLACK, environment, group_false_alarms, load_cases,
    match, metrics, signatures_only,
)
from agentaudit.security_reviewer import review_security

MODES = ("single", "four")
FORMAT_VERSION = 1


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()


def checksum(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def read_record(path):
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
        if checksum(record["payload"]) != record["sha256"]:
            raise ValueError("checksum differs")
        return record["payload"]
    except (OSError, ValueError, KeyError, TypeError) as problem:
        raise ValueError(f"cannot trust saved record {path.name}: {problem}") from problem


def save_record(path, payload, *, replace=False):
    # Publish complete files atomically; an interrupted write never looks cached.
    path.parent.mkdir(parents=True, exist_ok=True)
    wrapped = {"payload": payload, "sha256": checksum(payload)}
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         prefix=".pending-", delete=False) as stream:
            temporary = Path(stream.name)
            json.dump(wrapped, stream, indent=2, ensure_ascii=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        if replace:
            os.replace(temporary, path)
        else:
            os.link(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


@contextmanager
def study_lock(state):
    with (state / ".lock").open("a+") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("another process is using this study directory") from None
        try:
            yield
        finally:
            fcntl.flock(stream, fcntl.LOCK_UN)


def protocol(folder, cases, runs, model, output_token_limit, interval):
    if len(cases) > 1000 or sum((folder / name).stat().st_size for name in cases) > 20_000_000:
        raise ValueError("benchmark exceeds the file or size limit")
    record = environment(folder, sorted(cases))
    record.pop("started", None)
    record["packages"] = {name: importlib.metadata.version(name) for name in (
        "bandit", "semgrep", "ruff", "langgraph", "pydantic", "pytest", "coverage", "certifi")}
    for name in cases:
        path = folder / name
        if path.is_symlink() or not path.resolve().is_relative_to(folder):
            raise ValueError("benchmark sources must stay inside their directory")
        # This checks the synthetic marker and privacy/size policy before scans.
        code_to_send(path)
        marker = path.parent / "SYNTHETIC"
        record["sha256"][marker.relative_to(folder).as_posix()] = hashlib.sha256(marker.read_bytes()).hexdigest()
    return {
        "format_version": FORMAT_VERSION, "folder": str(folder),
        "runs": runs, "model_requested": model, "temperature": 0,
        "initial_output_token_limit": output_token_limit,
        "max_json_attempts_per_review": 2, "min_request_interval_seconds": interval,
        "order": "alternate single/four by repeat plus sorted case index",
        "testing_scope": "source-only; pytest and coverage not run",
        "line_slack": LINE_SLACK, "scored_categories": list(CATEGORIES),
        "scoring": "all planned files; unmatched scored observations need human adjudication",
        "timing": "saved service-call latency excludes pacing, static scans and aggregation",
        "static_scans": "once per source, reused across both modes and all repeats",
        "environment": record,
    }


def dump_result(result):
    return result.model_dump(mode="json", exclude={"findings": {"__all__": {"raw"}}})


def collect_tools(path):
    return [*review_security(path), *review_maintainability(path), *review_performance(path)]


class Paused(RuntimeError):
    pass


class Requests:
    def __init__(self, state, ask, model, interval, max_new_requests):
        self.state, self.ask, self.model = state, ask, model
        self.interval, self.max_new_requests = interval, max_new_requests
        self.new_requests, self.last_started, self.pause_reason = 0, None, None
        self.validation_error = None

    def for_trial(self, trial):
        slots = []

        def ask(instructions, request, *, max_output_tokens):
            if self.pause_reason:
                raise Paused(self.pause_reason)
            slot = f"{trial}-{len(slots) + 1:02d}"
            fingerprint = checksum({
                "instructions": re.sub(r"CODE-[0-9a-f]{16}", "CODE-MARKER", instructions),
                "request": re.sub(r"CODE-[0-9a-f]{16}", "CODE-MARKER", request),
                "model": self.model, "max_output_tokens": max_output_tokens})
            path = self.state / "requests" / f"{slot}.json"
            if path.exists():
                try:
                    saved = read_record(path)
                    if saved["prompt_sha256"] != fingerprint:
                        raise ValueError("saved prompt differs; start a new study")
                except (ValueError, KeyError) as problem:
                    self.validation_error = self.pause_reason = str(problem)
                    raise
                slots.append(saved)
                return ModelAnswer(**saved["answer"])
            if self.max_new_requests is not None and self.new_requests >= self.max_new_requests:
                self.pause_reason = "new-request limit reached; resume to continue"
                raise Paused(self.pause_reason)
            if self.last_started is not None:
                time.sleep(max(0, self.interval - (time.perf_counter() - self.last_started)))
            self.last_started = started = time.perf_counter()
            self.new_requests += 1
            try:
                answer = self.ask(instructions, request, max_output_tokens=max_output_tokens)
                if answer.model != self.model:
                    raise ValueError("returned model differs from the frozen requested model")
            except Exception as problem:
                reason = hide_text(f"{type(problem).__name__}: {problem}", set())
                failures = self.state / "failures"
                number = len(list(failures.glob(f"{slot}-*.json"))) + 1
                save_record(failures / f"{slot}-{number:03d}.json", {
                    "trial": trial, "slot": slot, "prompt_sha256": fingerprint,
                    "error": reason, "usage_complete": False,
                    "seconds": time.perf_counter() - started})
                self.pause_reason = f"model service failed; saved progress: {reason}"
                raise Paused(self.pause_reason) from problem
            saved = {
                "trial": trial, "slot": slot, "prompt_sha256": fingerprint,
                "instructions": instructions, "request": request,
                "max_output_tokens": max_output_tokens,
                "answer": answer._asdict(), "seconds": time.perf_counter() - started,
                "recorded_utc": datetime.now(timezone.utc).isoformat()}
            save_record(path, saved)
            slots.append(saved)
            return answer

        return ask, slots


def score(folder, cases, jobs, source=None):
    found, false_alarms, unscored, failures = set(), [], 0, 0
    expected = {label.id for labels in cases.values() for label in labels}
    for name, job in jobs.items():
        results = [ReviewResult.model_validate(item) for item in job["results"]]
        failures += sum(item.status == "failed" for item in results)
        all_findings = [finding for result in results for finding in result.findings
                        if source is None or finding.source == source]
        selected = [item for item in all_findings if item.reviewer == "security"
                    and item.category in CATEGORIES and item.line is not None]
        unscored += len(all_findings) - len(selected)
        selected = signatures_only(selected, folder / name)
        detected, unmatched = match(cases[name], selected)
        found |= detected
        for group in group_false_alarms(unmatched):
            false_alarms.append({
                "file": name, "category": group[0].category,
                "findings": [item.model_dump(mode="json", exclude={"raw"}) for item in group]})
    counts = len(found), len(false_alarms), len(expected - found)
    return {
        "true_positives": counts[0], "false_positive_candidates": counts[1],
        "false_negatives": counts[2], "provisional_metrics": metrics(*counts),
        "detected": sorted(found), "missed": sorted(expected - found),
        "unmatched_for_human_review": false_alarms,
        "unscored_observations": unscored, "failed_results": failures,
    }


def median(values):
    return statistics.median(values) if values else None


def summarize(state, folder, cases, frozen, pause_reason):
    jobs = [read_record(path) for path in sorted((state / "trials").glob("*.json"))]
    replies = [read_record(path) for path in sorted((state / "requests").glob("*.json"))]
    failures = [read_record(path) for path in sorted((state / "failures").glob("*.json"))]
    modes = {}
    for mode in MODES:
        repeats = []
        for repeat in range(1, frozen["runs"] + 1):
            selected = {job["file"]: job for job in jobs if job["mode"] == mode and job["repeat"] == repeat}
            if set(selected) != set(cases):
                continue
            usage = [entry for job in selected.values() for entry in job["usage"]]
            repeats.append({
                "repeat": repeat, "files": len(selected),
                "tools_and_ai": score(folder, cases, selected),
                "ai_only": score(folder, cases, selected, "ai"),
                "tools_only": score(folder, cases, selected, "tool"),
                "model_request_seconds": sum(job["model_request_seconds"] for job in selected.values()),
                "aggregation_seconds": sum(job["aggregation_seconds"] for job in selected.values()),
                "logical_requests": sum(entry["requests"] for entry in usage),
                "input_tokens": sum(entry["input_tokens"] for entry in usage),
                "output_tokens": sum(entry["output_tokens"] for entry in usage),
                "usage_complete": all(entry["usage_complete"] for entry in usage),
                "rejected_items": sum(len(entry["rejected"]) for entry in usage),
            })
        modes[mode] = {
            "complete_repeats": len(repeats), "repeats": repeats,
            "median_model_request_seconds": median([item["model_request_seconds"] for item in repeats]),
            "median_input_tokens": median([item["input_tokens"] for item in repeats]),
            "median_output_tokens": median([item["output_tokens"] for item in repeats]),
        }
    planned = len(cases) * frozen["runs"] * len(MODES)
    all_finished = len(jobs) == planned
    failed_reviews = sum(item["tools_and_ai"]["failed_results"] for mode in modes.values() for item in mode["repeats"])
    aggregation_failures = [job["trial"] for job in jobs if job.get("aggregation_error")]
    return {
        "protocol": frozen,
        "status": "complete" if all_finished and not failed_reviews and not aggregation_failures else "partial",
        "pause_reason": pause_reason, "finished_trials": len(jobs), "planned_trials": planned,
        "modes": modes, "service_failure_attempts": failures,
        "response_count": len(replies),
        "known_input_tokens": sum(item["answer"]["input_tokens"] or 0 for item in replies),
        "known_output_tokens": sum(item["answer"]["output_tokens"] or 0 for item in replies),
        "total_usage_complete": not failures and all(
            item["answer"]["input_tokens"] is not None and item["answer"]["output_tokens"] is not None
            for item in replies),
        "currency_spend": None,
        "shared_static_scan_seconds": sum(read_record(path)["seconds"] for path in (state / "static").glob("*.json")),
        "failed_service_seconds": sum(item["seconds"] for item in failures),
        "aggregation_failures": aggregation_failures,
        "notes": [
            "Unmatched seeded-taxonomy findings are provisional false positives until human review.",
            "Other reviewer domains and security categories are retained as unscored observations.",
            "Successful response latency excludes rate-limit waits, cached replay time and failed service attempts.",
            "Failed service attempts remain in the study even if a later resume succeeds.",
            "These are source-file cases, not real pull requests or dynamic test measurements.",
        ],
    }


def run_trials(folder, state, cases, frozen, requests, progress):
    for repeat in range(1, frozen["runs"] + 1):
        for index, name in enumerate(sorted(cases)):
            path = folder / name
            cache = state / "static" / f"case-{index + 1:04d}.json"
            if not cache.exists():
                started = time.perf_counter()
                results = collect_tools(path)
                save_record(cache, {"file": name, "seconds": time.perf_counter() - started,
                                    "results": [dump_result(item) for item in results]})
            saved = read_record(cache)
            if saved["file"] != name:
                raise ValueError("saved static results belong to a different case")
            tools = [ReviewResult.model_validate(item) for item in saved["results"]]
            order = MODES if (repeat + index) % 2 else tuple(reversed(MODES))
            for mode in order:
                trial = f"r{repeat:03d}-c{index + 1:04d}-{mode}"
                output = state / "trials" / f"{trial}.json"
                if output.exists():
                    read_record(output)
                    continue
                ask, slots = requests.for_trial(trial)
                run = review_source(mode, path, tools, ask=ask,
                                    output_token_limit=frozen["initial_output_token_limit"])
                if requests.pause_reason:
                    return
                started = time.perf_counter()
                report, aggregation_error = None, None
                try:
                    report = json.loads(export_report_json(aggregate_reviews(
                        list(run.results), reviewed_target=path)))
                except Exception as problem:
                    aggregation_error = hide_text(f"{type(problem).__name__}: {problem}", set())
                aggregation_seconds = time.perf_counter() - started
                save_record(output, {
                    "trial": trial, "repeat": repeat, "file": name, "mode": mode,
                    "results": [dump_result(item) for item in run.results],
                    "usage": list(run.usage), "review_wall_seconds": run.elapsed_seconds,
                    "model_request_seconds": sum(item["seconds"] for item in slots),
                    "aggregation_seconds": aggregation_seconds,
                    "aggregation_error": aggregation_error, "report": report})
                if progress:
                    progress(f"Finished {trial}: {name}")


def check_settings(runs, output_token_limit, interval, max_new_requests):
    if type(runs) is not int or runs < 1:
        raise ValueError("runs must be a positive integer")
    if type(output_token_limit) is not int or output_token_limit < 4 or output_token_limit % 4:
        raise ValueError("output token limit must be a positive multiple of four")
    if type(interval) not in (int, float) or not math.isfinite(interval) or not 0 <= interval <= 60:
        raise ValueError("request interval must be between zero and 60 seconds")
    if max_new_requests is not None and (type(max_new_requests) is not int or max_new_requests < 0):
        raise ValueError("max_new_requests must be a nonnegative integer")


def evaluate(folder, state, *, runs=3, output_token_limit=4096, interval=2.0,
             resume=False, max_new_requests=None, ask=None, model=None, progress=None):
    check_settings(runs, output_token_limit, interval, max_new_requests)
    folder, state = Path(folder).resolve(), Path(state).resolve()
    if state.is_relative_to(folder) or folder.is_relative_to(state):
        raise ValueError("study directory must be separate from benchmark inputs")
    cases = load_cases(folder)
    selected_model = model or setting("GEMINI_MODEL") or DEFAULT_MODEL
    frozen = protocol(folder, cases, runs, selected_model, output_token_limit, interval)
    if resume:
        if not state.is_dir():
            raise ValueError("resume requires an existing study directory")
    else:
        try:
            state.mkdir(parents=True, exist_ok=False)
        except FileExistsError:
            raise ValueError("study directory exists; use --resume or choose a new directory") from None
    with study_lock(state):
        manifest = state / "manifest.json"
        if resume:
            if read_record(manifest) != frozen:
                raise ValueError("inputs, code or settings changed; start a new study")
        else:
            save_record(manifest, frozen)
        requests = Requests(state, ask or ask_gemini, selected_model, interval, max_new_requests)
        run_trials(folder, state, cases, frozen, requests, progress)
        if requests.validation_error:
            raise ValueError(requests.validation_error)
        # Refuse to finalize if source/config/code changed while requests ran.
        if protocol(folder, cases, runs, selected_model, output_token_limit, interval) != frozen:
            raise ValueError("study inputs changed during review; results retained but not finalized")
        report = summarize(state, folder, cases, frozen, requests.pause_reason)
        save_record(state / "summary.json", report, replace=True)
        return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", help="prepared synthetic corpus with labels.json")
    parser.add_argument("--state", required=True, help="new study directory, outside the input corpus")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--output-token-limit", type=int, default=4096)
    parser.add_argument("--interval", type=float, default=2.0)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--max-new-requests", type=int)
    args = parser.parse_args(argv)
    try:
        report = evaluate(
            args.folder, args.state, runs=args.runs, output_token_limit=args.output_token_limit,
            interval=args.interval, resume=args.resume, max_new_requests=args.max_new_requests,
            progress=lambda message: print(message, flush=True))
    except (OSError, ValueError) as problem:
        parser.error(str(problem))
    print(f"Study {report['status']}: {report['finished_trials']}/{report['planned_trials']} trials.")
    print(f"Saved results in {Path(args.state).resolve()}")
    if report["pause_reason"]:
        print(report["pause_reason"])
    return 0 if report["status"] == "complete" else 1


if __name__ == "__main__":
    raise SystemExit(main())
