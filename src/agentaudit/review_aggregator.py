from agentaudit.findings import ReviewResult
import re
import json
from pydantic import BaseModel

SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}


SECRET_PATTERN = re.compile(
    r"""(?i)(['"]?\b(?:password|passwd|pwd|api[_-]?key|client[_-]?secret|access[_-]?token|secret|token)\b['"]?\s*[:=]\s*)"""
    r"""(?:(['"])[^\r\n]*?\2|[^\s,;]+)"""
)

BEARER_PATTERN = re.compile(
    r"(?i)(\bBearer\s+)[A-Za-z0-9._~+/\-=]+"
)

PRIVATE_KEY_PATTERN = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    re.DOTALL,
)


def redact_secrets(text):
    #hides common secret values before displaying them

    if text is None:
        return None

    text = PRIVATE_KEY_PATTERN.sub("[REDACTED PRIVATE KEY]", text)

    text = SECRET_PATTERN.sub(
        lambda match: match.group(1) + "[REDACTED]",
        text,
    )

    text = BEARER_PATTERN.sub(
        lambda match: match.group(1) + "[REDACTED]",
        text,
    )

    return text


def group_findings(findings):
    #grouping related findings without removing the originals

    groups = []
    group_lookup = {}

    for finding in findings:

        #should only group findings with a known category and line
        key = None

        if finding.category and finding.line is not None:
            key = (
                finding.file,
                finding.line,
                finding.category,
            )

        if key is not None and key in group_lookup:
            group = group_lookup[key]
            group["reported_by"].append(finding)

        else:
            group = {
                "file": finding.file,
                "line": finding.line,
                "category": finding.category,
                "severity": finding.severity,
                "reported_by": [finding],
            }

            groups.append(group)

            if key is not None:
                group_lookup[key] = group

        #using the highest severity reported for this issue
        group["severity"] = min(
            (item.severity for item in group["reported_by"]),
            key=lambda severity: SEVERITY_ORDER[severity])

    return groups


def find_disagreements(groups):
    #identifies differences in severity for the same issue

    disagreements = []

    for group in groups:
        findings = group["reported_by"]

        #collecting the different severity ratings
        severities = {finding.severity for finding in findings}

        if len(severities) > 1:
            disagreements.append({
                "type": "severity",
                "file": group["file"],
                "line": group["line"],
                "assessments": [
                    {
                        "reviewer": finding.reviewer,
                        "tool": finding.tool,
                        "severity": finding.severity,
                    }
                    for finding in findings
                ],
            })
        
        #check each source for an AI false-positive assessment
        for finding in group["reported_by"]:
            if finding.likely_false_positive:
                disagreements.append({
                    "type": "likely_false_positive",
                    "file": finding.file,
                    "line": finding.line,
                    "reviewer": finding.reviewer,
                    "tool": finding.tool,
                    "rule_id": finding.rule_id,
                    "ai_note": finding.ai_note})

    return disagreements

def aggregate_reviews(results: list[ReviewResult], expected_tools=None, *, reviewed_target=None, commit_sha=None, run_time=None):
    #combines reviewer results into a prioritized report

    findings = []
    failed_tools = []

    for result in results:
        #collects findings from every reviewer
        findings.extend(result.findings)

        #keeps track of tools that could not complete
        if result.status == "failed":
            failed_tools.append(result)

     #tracking every expected tool, including those that never ran
    if expected_tools is None:
        expected_tools = []

    tool_names = list(expected_tools)

    #including tools that returned results but weren't on the expected list
    for result in results:
        name = (result.reviewer, result.tool)

        if name not in tool_names:
            tool_names.append(name)

    tool_statuses = []

    for reviewer, tool in tool_names:
        matching = [
            result for result in results
            if result.reviewer == reviewer and result.tool == tool
        ]

        if not matching:
            status = "not_run"
        elif all(result.status == "completed" for result in matching):
            status = "completed"
        elif all(result.status == "failed" for result in matching):
            status = "failed"
        else:
            status = "partial"

        tool_statuses.append({
            "reviewer": reviewer,
            "tool": tool,
            "status": status,
        })

    #sorts findings from highest to lowest severity
    findings.sort(
        key=lambda finding: SEVERITY_ORDER[finding.severity])

     #counting findings at each severity level
    severity_counts = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
    }

    for finding in findings:
        severity_counts[finding.severity] += 1

    #counting findings by their source
    source_counts = {
        "tool": 0,
        "ai": 0}

    for finding in findings:
        source_counts[finding.source] += 1
    
     #determining whether the overall review completed
    if not results:
        review_status = "not_run"
    elif not any(r.status == "completed" for r in results):
        review_status = "failed"
    elif any(t["status"] != "completed" for t in tool_statuses):
        review_status = "partial"
    else:
        review_status = "complete"

    groups = group_findings(findings)
    disagreements = find_disagreements(groups)

    return {
        "findings": findings,
        "failed_tools": failed_tools,
        "total_findings": len(findings),
        "severity_counts": severity_counts,
        "source_counts": source_counts,
        "review_status": review_status,
        "tool_statuses": tool_statuses,
        "groups": groups,
        "disagreements": disagreements,
        "metadata": {
            "target": reviewed_target,
            "commit": commit_sha,
            "run_time": run_time,
            "decision": "waiting for human review"},
    }

def format_report(report):
    #converting aggregated findings into a readable text report

    counts = report["severity_counts"]
    sources = report["source_counts"]

    lines = [
        "AgentAudit Review Report",
        "========================",
        f"Reviewed: {redact_secrets(report['metadata']['target'] or 'Not provided')}",
        f"Commit: {redact_secrets(report['metadata']['commit'] or 'Not provided')}",
        f"Run time: {redact_secrets(report['metadata']['run_time'] or 'Not provided')}",
        f"Decision: {report['metadata']['decision']}",
        f"Review status: {report['review_status'].upper()}",
        f"Total findings: {report['total_findings']}",
        f"Grouped issues: {len(report['groups'])}",
        (
            f"Severity: Critical={counts['critical']}, "
            f"High={counts['high']}, "
            f"Medium={counts['medium']}, "
            f"Low={counts['low']}"
        ),
        (
            f"Sources: Tool={sources['tool']}, "
            f"AI={sources['ai']}"
        ),
        "",
        "Tool Statuses:",
    ]

     #displaying every tool, including tools that did not run
    if report["tool_statuses"]:
        for item in report["tool_statuses"]:
            lines.append(
                f"- {item['reviewer']}/{item['tool']}: {item['status']}"
            )
    else:
        lines.append("- None")

    lines.extend(["", "Failed Tools:"])

    #reporting tool execution failures
    if report["failed_tools"]:
        for result in report["failed_tools"]:
            lines.append(
                f"- {result.reviewer}/{result.tool}: {redact_secrets(result.error)}"
            )
    else:
        lines.append("- None")

    lines.extend(["", "Disagreements:"])

    if not report["disagreements"]:
        lines.append("- None")

    for disagreement in report["disagreements"]:
        location = disagreement["file"]

        if disagreement["line"] is not None:
            location += f":{disagreement['line']}"

        if disagreement["type"] == "severity":
            assessments = ", ".join(
                f"{item['reviewer']}/{item['tool']}={item['severity']}"
                for item in disagreement["assessments"]
            )

            message = (
                f"Severity disagreement at {location}: {assessments}"
            )

        elif disagreement["type"] == "likely_false_positive":
            message = (
                f"Likely false positive at {location}: "
                f"{disagreement['reviewer']}/{disagreement['tool']} "
                f"(rule {disagreement['rule_id']}). "
                f"AI reason: {disagreement['ai_note'] or 'Not provided'}"
            )

        else:
            continue

        lines.append("- " + redact_secrets(message))

    lines.extend(["", "Findings:"])

    if not report["groups"]:
        lines.append("- None")

    for index, group in enumerate(report["groups"], start=1):

        #using the first finding's message as the issue heading
        main_finding = group["reported_by"][0]

        location = redact_secrets(group["file"])
        if group["line"] is not None:
            location += f":{group['line']}"

        lines.extend([
            "",
            f"{index}. [{group['severity'].upper()}] "
            f"{redact_secrets(main_finding.message)}",
            f"   Location: {location}",
            "   Reported by:",
        ])

        #showing every source that reported this issue
        for finding in group["reported_by"]:
            lines.extend([
                f"   - Reviewer: {finding.reviewer}; Tool: {finding.tool}",
                f"     Source: {finding.source}",
                f"     Rule: {redact_secrets(finding.rule_id)}",
                f"     Severity: {finding.severity.upper()}",
                f"     Message: {redact_secrets(finding.message)}",
            ])

            if finding.evidence:
                lines.append("     Evidence:")

                for evidence_line in redact_secrets(finding.evidence).splitlines():
                    lines.append(f"        {evidence_line}")

            if finding.ai_note:
                lines.append(
                    f"     AI note: {redact_secrets(finding.ai_note)}"
                )

    return "\n".join(lines)


def sanitize_report_data(value):
    #converting report data into a redacted, JSON-safe format

    #converting Pydantic objects into ordinary dictionaries
    if isinstance(value, BaseModel):
        return sanitize_report_data(value.model_dump(mode="json"))

    #recursively sanitizing dictionaries
    if isinstance(value, dict):
        cleaned = {}

        for key, item in value.items():
            #raw scanner data can contain unrecognized secrets
            #keep it internally, but do not include it in exports
            if key == "raw":
                continue

            cleaned[str(key)] = sanitize_report_data(item)

        return cleaned

    #recursively sanitizing lists and tuples
    if isinstance(value, (list, tuple)):
        return [sanitize_report_data(item) for item in value]

    #hiding recognizable secrets in text
    if isinstance(value, str):
        return redact_secrets(value)

    #numbers, booleans, and None need no conversion
    return value


def export_report_json(report):
   #generating a redacted JSON version of the review report

    safe_report = sanitize_report_data(report)

    return json.dumps(safe_report, indent=2)
