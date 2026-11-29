import time
from pathlib import Path

from agentaudit.bandit_runner import run_bandit
from agentaudit.findings import Finding, ReviewResult
from agentaudit.semgrep_runner import run_semgrep

# each tool names its checks differently, so both are mapped to shared categories.
# checks that are only informational, such as B404, have no category
BANDIT_CATEGORIES = {
    "B102": "code-injection",
    "B105": "hardcoded-credential",
    "B106": "hardcoded-credential",
    "B107": "hardcoded-credential",
    "B301": "unsafe-deserialization",
    "B302": "unsafe-deserialization",
    "B307": "code-injection",
    "B506": "unsafe-deserialization",
    "B601": "command-injection",
    "B602": "command-injection",
    "B604": "command-injection",
    "B605": "command-injection",
    "B608": "sql-injection",
    "B609": "command-injection",
}

SEMGREP_CATEGORIES = {
    "subprocess-shell-true": "command-injection",
    "shell-command": "command-injection",
    "dynamic-code-execution": "code-injection",
    "unsafe-pickle-load": "unsafe-deserialization",
    "unsafe-yaml-load": "unsafe-deserialization",
    "hardcoded-credential": "hardcoded-credential",
    "sql-string-formatting": "sql-injection",
}

BANDIT_SEVERITIES = {"UNDEFINED": "low", "LOW": "low", "MEDIUM": "medium", "HIGH": "high"}

SEMGREP_SEVERITIES = {
    "INFO": "low", "WARNING": "medium", "ERROR": "high",
    "LOW": "low", "MEDIUM": "medium", "HIGH": "high", "CRITICAL": "critical",
}


def source_code(target, start, end):
    #only "\n" ends a line for both scanners. splitlines() would also split on form feeds
    lines = Path(target).read_text(encoding="utf-8-sig").split("\n")
    return "\n".join(lines[start - 1:end]).strip()


def bandit_finding(raw, target):
    #bandit may report a middle line of a long statement, so use the whole range
    start, end = min(raw["line_range"]), max(raw["line_range"])

    return Finding(
        reviewer="security",
        tool="bandit",
        rule_id=raw["test_id"],
        severity=BANDIT_SEVERITIES[raw["issue_severity"]],
        raw_severity=raw["issue_severity"],
        message=raw["issue_text"],
        category=BANDIT_CATEGORIES.get(raw["test_id"]),
        file=target,
        line=start,
        end_line=end,
        #bandit's own snippet, kept in raw, also includes neighbouring lines
        evidence=source_code(target, start, end),
        raw=raw,
    )


def semgrep_finding(raw, target):
    start, end = raw["start"]["line"], raw["end"]["line"]

    return Finding(
        reviewer="security",
        tool="semgrep",
        rule_id=raw["check_id"],
        severity=SEMGREP_SEVERITIES[raw["extra"]["severity"]],
        raw_severity=raw["extra"]["severity"],
        message=raw["extra"]["message"],
        category=SEMGREP_CATEGORIES.get(raw["check_id"]),
        file=target,
        line=start,
        end_line=end,
        #semgrep does not return the matched code, so read those lines from the file
        evidence=source_code(target, start, end),
        raw=raw,
    )


def review_with(tool, scan, convert, target):
    #runs one scanner and reports whether it finished
    start = time.perf_counter()

    try:
        findings = [convert(raw, target) for raw in scan(target)]
        status, error = "completed", None
    #any problem must appear as a failed review, never as a clean one
    except Exception as problem:
        findings = []
        status, error = "failed", f"{type(problem).__name__}: {problem}"

    return ReviewResult(
        reviewer="security",
        tool=tool,
        status=status,
        file=target,
        findings=findings,
        error=error,
        elapsed_seconds=time.perf_counter() - start,
    )


def review_security(target):
    #this function reviews one file with both scanners and keeps their results separate
    target = str(target)

    return [
        review_with("bandit", run_bandit, bandit_finding, target),
        review_with("semgrep", run_semgrep, semgrep_finding, target),
    ]
