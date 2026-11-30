from agentaudit.financial_runner import run_financial_check
from agentaudit.findings import Finding
from agentaudit.review_tool import review_with, source_code

RULES = {
    "missing-positive-amount-guard": (
        "medium", "No local positive-amount check was recognized before this balance debit. "
        "Review callers and reject non-positive amounts before mutation; delegated validation "
        "and complex control flow may require manual review."),
    "decimal-from-inexact-float": (
        "low", "This Decimal constructor receives a float literal whose exact binary value "
        "differs from its displayed decimal value. Use a decimal string or integer minor units "
        "when the displayed monetary value is intended."),
}


def financial_finding(raw, target):
    severity, message = RULES[raw["rule"]]
    return Finding(
        reviewer="security", tool="finance-check", rule_id=raw["rule"],
        category="money-logic", severity=severity, message=message,
        file=str(target), line=raw["line"], end_line=raw["end_line"],
        evidence=source_code(target, raw["line"], raw["end_line"]), raw=raw)


def review_financial(target):
    return review_with("security", "finance-check", run_financial_check,
                       financial_finding, str(target))
