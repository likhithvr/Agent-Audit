#helpers that every reviewer uses to turn tool output into the shared format
import time
from pathlib import Path

from agentaudit.findings import ReviewResult


def source_code(target, start, end):
    #only "\n" ends a line for the tools. splitlines() would also split on form feeds
    lines = Path(target).read_text(encoding="utf-8-sig").split("\n")
    return "\n".join(lines[start - 1:end]).strip()


def review_with(reviewer, tool, scan, convert, target):
    #runs one tool and reports whether it finished
    start = time.perf_counter()

    try:
        findings = [convert(raw, target) for raw in scan(target)]
        status, error = "completed", None
    #any problem must appear as a failed review, never as a clean one
    except Exception as problem:
        findings = []
        status, error = "failed", f"{type(problem).__name__}: {problem}"

    return ReviewResult(
        reviewer=reviewer,
        tool=tool,
        status=status,
        file=target,
        findings=findings,
        error=error,
        elapsed_seconds=time.perf_counter() - start,
    )
