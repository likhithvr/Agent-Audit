#helpers that every reviewer uses to turn tool output into the shared format
import time

from agentaudit.findings import ReviewResult
from agentaudit.redaction import hide_in_findings, hide_in_source, hide_text


def source_code(target, start, end):
    #only "\n" ends a line for the tools. splitlines() would also split on form feeds
    lines = hide_in_source(target)[0].split("\n")
    return "\n".join(lines[start - 1:end]).strip()


def review_with(reviewer, tool, scan, convert, target):
    #runs one tool and reports whether it finished
    start = time.perf_counter()

    try:
        findings = hide_in_findings([convert(raw, target) for raw in scan(target)], target)
        status, error = "completed", None
    #any problem must appear as a failed review, never as a clean one
    except Exception as problem:
        findings = []
        status, error = "failed", hide_text(f"{type(problem).__name__}: {problem}", set())

    return ReviewResult(
        reviewer=reviewer,
        tool=tool,
        status=status,
        file=target,
        findings=findings,
        error=error,
        elapsed_seconds=time.perf_counter() - start,
    )
