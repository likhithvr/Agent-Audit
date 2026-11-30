"""One agent versus four roles on identical, precomputed static tool results.

This module never runs reviewed code, pytest, coverage, or scanners. Callers
collect static results separately and provide the same inputs to both modes.
"""
import time
from dataclasses import dataclass
from pathlib import Path

from agentaudit.ai_step import add_ai_review, add_single_review
from agentaudit.findings import ReviewResult
from agentaudit.gemini_runner import ask_gemini
from agentaudit.workflow import REVIEWERS, run_review

STATIC_TOOLS = {
    "security": {"bandit", "semgrep"},
    "maintainability": {"ruff"},
    "testing": set(),
    "performance": {"ruff", "loop-check"},
}


@dataclass(frozen=True)
class SourceReview:
    mode: str
    results: tuple[ReviewResult, ...]
    usage: tuple[dict, ...]
    elapsed_seconds: float
    initial_output_token_limit: int
    per_request_output_token_limit: int
    testing_scope: str = "source-only; pytest and coverage not run"


def validate_inputs(target, tool_results):
    path = Path(target).resolve()
    if not path.is_file() or path.suffix not in (".py", ".pyw"):
        raise ValueError("select an existing Python source file")
    results, seen = list(tool_results), set()
    for result in results:
        if not isinstance(result, ReviewResult):
            raise ValueError("provide static ReviewResult objects")
        key = (result.reviewer, result.tool)
        if result.tool not in STATIC_TOOLS[result.reviewer] or key in seen:
            raise ValueError("only one result per static tool and reviewer is allowed")
        seen.add(key)
        files = [result.file, *(finding.file for finding in result.findings)]
        if any(file is None or Path(file).resolve() != path for file in files):
            raise ValueError("all tool results must belong to the selected source file")
        if any(finding.source != "tool" or finding.ai_note is not None
               or finding.likely_false_positive for finding in result.findings):
            raise ValueError("provide tools before AI annotations")
    return path, results


def review_source(mode, target, tool_results, *, related_files=(), ask=None,
                  log=None, output_token_limit=4096):
    """Run one source-only mode; limits are equal across the initial 1/4 calls.

    Each logical review can retry malformed JSON once, so retries can double the
    initial output ceiling. The Gemini HTTP client separately retries transient
    errors once. Usage records count logical calls, not hidden HTTP attempts.
    A supplied ask callback must accept max_output_tokens as a keyword argument.
    """
    if mode not in ("single", "four"):
        raise ValueError("mode must be single or four")
    if type(output_token_limit) is not int or output_token_limit < 4 or output_token_limit % 4:
        raise ValueError("output_token_limit must be a positive multiple of four")
    path, tools = validate_inputs(target, tool_results)
    related_files = tuple(related_files)
    limit = output_token_limit if mode == "single" else output_token_limit // 4
    records = []

    def ask_limited(instructions, request):
        return (ask or ask_gemini)(instructions, request, max_output_tokens=limit)

    def record(entry):
        entry = {**entry, "mode": mode, "max_output_tokens": limit}
        records.append(entry)
        if log:
            log(entry.copy())

    started = time.perf_counter()
    if mode == "single":
        results = add_single_review(
            path, tools, ask=ask_limited, log=record, related_files=related_files)
    else:
        def handler(reviewer):
            supplied = [item for item in tools if item.reviewer == reviewer]

            def run(_):
                return add_ai_review(
                    reviewer, path, supplied, ask=ask_limited, log=record,
                    related_files=related_files, source_only=True)
            return run

        state = run_review(path.parent, [path.name], handlers={
            reviewer: handler(reviewer) for reviewer in REVIEWERS})
        results = state["results"]
    return SourceReview(
        mode=mode, results=tuple(results), usage=tuple(records),
        elapsed_seconds=time.perf_counter() - started,
        initial_output_token_limit=output_token_limit,
        per_request_output_token_limit=limit)
