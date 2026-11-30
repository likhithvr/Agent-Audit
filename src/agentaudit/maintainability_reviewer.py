from agentaudit.ai_step import add_ai_review
from agentaudit.findings import Finding
from agentaudit.review_tool import review_with, source_code
from agentaudit.ruff_runner import run_ruff

# what each ruff check means for maintaining the code, and how serious it is.
# complex functions are harder to change safely, so they rank higher
CHECKS = {
    "C901": ("high-complexity", "medium"),
    "PLR0911": ("too-many-returns", "low"),
    "PLR0912": ("too-many-branches", "medium"),
    "PLR0913": ("too-many-inputs", "low"),
    "PLR0915": ("long-function", "low"),
}


def ruff_finding(raw, target):
    category, severity = CHECKS[raw["code"]]
    start, end = raw["location"]["row"], raw["end_location"]["row"]

    return Finding(
        reviewer="maintainability",
        tool="ruff",
        rule_id=raw["code"],
        severity=severity,
        raw_severity=raw.get("severity"),
        message=raw["message"],
        category=category,
        file=target,
        line=start,
        end_line=end,
        evidence=source_code(target, start, end),
        raw=raw,
    )


def review_maintainability(target):
    #this function reviews how easy one file is to understand and change
    target = str(target)

    return [review_with("maintainability", "ruff", run_ruff, ruff_finding, target)]


def maintainability_agent(target, ask=None, log=None):
    #the maintainability reviewer agent: ruff first, then the ai step
    return add_ai_review(
        "maintainability", target, review_maintainability(target), ask=ask, log=log)
