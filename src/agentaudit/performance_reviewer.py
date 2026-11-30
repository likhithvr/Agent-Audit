#reviews code that may become slow when there are many transactions
from functools import partial

from agentaudit.ai_step import add_ai_review
from agentaudit.findings import Finding
from agentaudit.loop_runner import run_loop_check
from agentaudit.review_tool import review_with, source_code
from agentaudit.ruff_runner import run_ruff

# ruff's checks for work that python can do faster. PERF203 only matters for
# older python versions, so it is left out
RUFF_RULES = ("PERF101", "PERF102", "PERF401", "PERF402", "PERF403")

# category, severity and advice for each repeated call. these are possible
# problems read from the code, not measured slowdowns
LOOP_CHECKS = {
    "database-call-in-loop": (
        "repeated-query", "medium",
        "may query the database on every pass of the loop on line {loop}. Consider "
        "reading or writing the rows together, while keeping the checks each row needs."),
    "network-call-in-loop": (
        "blocking-call", "medium",
        "waits for the network on every pass of the loop on line {loop}. Consider "
        "requesting the data together or running the requests at the same time."),
    "commit-in-loop": (
        "locking", "low",
        "saves on every pass of the loop on line {loop}. One transaction for the batch "
        "is faster, but it changes what stays saved when a later step fails."),
}


def ruff_finding(raw, target):
    start, end = raw["location"]["row"], raw["end_location"]["row"]

    return Finding(
        reviewer="performance",
        tool="ruff",
        rule_id=raw["code"],
        severity="low",
        raw_severity=raw.get("severity"),
        message=raw["message"],
        category="slow-loop",
        file=target,
        line=start,
        end_line=end,
        evidence=source_code(target, start, end),
        raw=raw,
    )


def loop_finding(raw, target):
    category, severity, advice = LOOP_CHECKS[raw["rule"]]

    return Finding(
        reviewer="performance",
        tool="loop-check",
        rule_id=raw["rule"],
        severity=severity,
        message=f"{raw['call']} {advice.format(loop=raw['loop_line'])}",
        category=category,
        file=target,
        line=raw["line"],
        end_line=raw["end_line"],
        evidence=source_code(target, raw["line"], raw["end_line"]),
        raw=raw,
    )


def review_performance(target):
    #this function checks one file for slow code. the file is read and never run
    target = str(target)

    return [
        review_with("performance", "ruff", partial(run_ruff, rules=RUFF_RULES), ruff_finding, target),
        review_with("performance", "loop-check", run_loop_check, loop_finding, target),
    ]


def performance_agent(target, ask=None, log=None):
    #the performance reviewer agent: its tools first, then the ai step
    return add_ai_review("performance", target, review_performance(target), ask=ask, log=log)
