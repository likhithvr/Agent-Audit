from agentaudit.findings import ReviewResult, Finding
import re
import json
import io
import tokenize
import unicodedata
from pydantic import BaseModel
from pathlib import Path
from datetime import date, datetime
from agentaudit.redaction import hide_in_source, hide_text

SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
}


SECRET_PATTERN = re.compile(
    r"""(?i)(\b[A-Za-z0-9_]*(?:password|passwd|pwd|api[_-]?key|client[_-]?secret|access[_-]?token|secret|token|private[_-]?key)\b['"]?\s*[:=]\s*)(?:(['"])[^\r\n]*?\2|[^\s,;)\]}'"]+)"""
)

URL_PASSWORD_PATTERN = re.compile(
    r"(://[^/\s:@'\"]*:)[^/\s@'\"]+(@)"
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

    text = hide_text(str(text), set())
    text = PRIVATE_KEY_PATTERN.sub("[REDACTED PRIVATE KEY]", text)

    text = SECRET_PATTERN.sub(
        lambda match: match.group(1) + "[REDACTED]",
        text,
    )

    text = BEARER_PATTERN.sub(
        lambda match: match.group(1) + "[REDACTED]",
        text,
    )

    text = URL_PASSWORD_PATTERN.sub(
        lambda match: (
            match.group(1) + "[REDACTED]" + match.group(2)
        ),
        text,
    )

    return text


def escape_text(value):
    text = str(value) if value is not None else ""
    return "".join(
        char.encode("unicode_escape").decode("ascii")
        if unicodedata.category(char) in ("Cc", "Cf", "Cs", "Zl", "Zp") else char
        for char in text)


def display_text(value):
    #untrusted text must not create new headings or terminal control sequences
    return escape_text(redact_secrets(value))


def span_gap(first, second):
    if first.line is None or second.line is None:
        return float("inf")
    return max(first.line - (second.end_line or second.line),
               second.line - (first.end_line or first.line), 0)


def origin(finding):
    return finding.reviewer, finding.tool


def adjacent_groups(first, second):
    if not first["category"] or first["file"] != second["file"] or first["category"] != second["category"]:
        return False
    left, right = first["reported_by"], second["reported_by"]
    if {origin(item) for item in left} & {origin(item) for item in right}:
        return False
    return all(span_gap(a, b) <= 1 for a in left for b in right)


def join_adjacent(groups):
    #first resolve exact overlaps, then join only unique mutual nearby matches
    neighbors = [[j for j, other in enumerate(groups) if i != j and adjacent_groups(group, other)]
                 for i, group in enumerate(groups)]
    used, merged = set(), []
    for i, group in enumerate(groups):
        if i in used:
            continue
        if len(neighbors[i]) == 1:
            j = neighbors[i][0]
            if j not in used and neighbors[j] == [i]:
                group["reported_by"].extend(groups[j]["reported_by"])
                used.add(j)
        group["reported_by"].sort(key=lambda item: SEVERITY_ORDER[item.severity])
        group["severity"] = group["reported_by"][0].severity
        group["line"] = min((item.line for item in group["reported_by"] if item.line is not None), default=None)
        merged.append(group)
        used.add(i)
    return sorted(merged, key=lambda group: (SEVERITY_ORDER[group["severity"]], group["file"], group["line"] or 0))




def group_findings(findings):
    #group overlaps first, then unambiguous cross-tool findings one line apart

    groups = []

    for finding in findings:
        matching_group = None

        if finding.category and finding.line is not None:
            for group in groups:
                if (
                    group["file"] != finding.file
                    or group["category"] != finding.category
                ):
                    continue

                #check whether the new finding overlaps every source already grouped with this issue
                overlaps = all(
                    span_gap(previous, finding) == 0
                    and (origin(previous) != origin(finding) or previous == finding)
                    for previous in group["reported_by"]
                )

                if overlaps:
                    matching_group = group
                    break

        if matching_group is None:
            matching_group = {
                "file": finding.file,
                "line": finding.line,
                "category": finding.category,
                "severity": finding.severity,
                "reported_by": [],
            }
            groups.append(matching_group)

        matching_group["reported_by"].append(finding)

        matching_group["severity"] = min(
            (
                item.severity
                for item in matching_group["reported_by"]
            ),
            key=lambda severity: SEVERITY_ORDER[severity],
        )

    return join_adjacent(groups)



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

    #converting date objects to ISO 8601 strings
    if isinstance(run_time, (datetime, date)):
        run_time = run_time.isoformat()
    if isinstance(reviewed_target, Path):
        reviewed_target = str(reviewed_target)

    for result in results:
        #collects findings from every reviewer
        findings.extend(result.findings)

        #keeps track of tools that could not complete
        if result.status == "failed":
            failed_tools.append({
                "reviewer": result.reviewer,
                "tool": result.tool,
                "file": result.file or reviewed_target,
                "error": result.error,
    })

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


def evidence_source_path(finding, reviewed_target):
    target = Path(reviewed_target).resolve()
    reported_file = Path(finding.file)

    #locating the reported file
    if target.is_file():
        if reported_file.is_absolute():
            source = reported_file.resolve()
        elif reported_file.resolve() == target:
            source = target
        else:
            source = (target.parent / reported_file).resolve()

        if source != target:
            return None

    elif target.is_dir():
        source = (
            reported_file
            if reported_file.is_absolute()
            else target / reported_file
        ).resolve()

        #do not read files outside the reviewed project
        if not source.is_relative_to(target):
            return None
    else:
        return None

    return source if source.is_file() else None


def canonical_quote(text):
    #secret placeholders can differ between the reviewers
    return redact_secrets(text).strip()


def source_view(source):
    #use syntax-aware masking for code, not the broad assignment filter for logs
    code, values = hide_in_source(source)
    code = hide_text(code, {value for value in values if "\n" not in value})
    lines = code.split("\n")
    comments = [token for token in tokenize.generate_tokens(io.StringIO(code).readline)
                if token.type == tokenize.COMMENT]
    for token in reversed(comments):
        row, start = token.start
        end = token.end[1]
        lines[row - 1] = lines[row - 1][:start] + redact_secrets(token.string) + lines[row - 1][end:]
    code = "\n".join(lines)
    code = PRIVATE_KEY_PATTERN.sub(
        lambda match: "[REDACTED PRIVATE KEY]" + "\n" * match.group().count("\n"), code)
    return BEARER_PATTERN.sub(lambda match: match.group(1) + "[REDACTED]", code).split("\n")


def numbered_source_evidence(finding, numbered, raw, hidden):
    numbers = [int(match.group(1)) for match in numbered]
    if finding.line not in numbers or numbers != sorted(set(numbers)):
        return None
    rebuilt = []
    for match, number in zip(numbered, numbers):
        if number < 1 or number > len(raw):
            return None
        if finding.end_line is not None and not finding.line <= number <= finding.end_line:
            return None
        quoted = match.group(2)
        if canonical_quote(quoted) not in (canonical_quote(raw[number - 1]), canonical_quote(hidden[number - 1])):
            return None
        indent = quoted[:len(quoted) - len(quoted.lstrip())]
        rebuilt.append(f"{number}: {indent}{hidden[number - 1].strip()}")
    return "\n".join(rebuilt)


def source_evidence(finding, reviewed_target):
    #check the quote, then rebuild it from privacy-filtered source, not model text
    if not finding.evidence or finding.line is None or not reviewed_target:
        return None

    try:
        source = evidence_source_path(finding, reviewed_target)
        if source is None:
            return None
        raw = source.read_text(encoding="utf-8-sig").split("\n")
        hidden = source_view(source)
    except (OSError, UnicodeError, SyntaxError, ValueError, tokenize.TokenError):
        return None

    evidence_lines = finding.evidence.rstrip("\n").split("\n")
    #some reviewers format evidence as "12: code here"
    numbered = [
        re.fullmatch(r"(\d+):\s?(.*)", line)
        for line in evidence_lines
    ]

    if all(numbered):
        return numbered_source_evidence(finding, numbered, raw, hidden)

    #other reviewers provide ordinary source-code snippets
    start = finding.line - 1

    if finding.end_line is not None:
        end = finding.end_line
    else:
        end = start + len(evidence_lines)

    if start < 0 or end > len(raw):
        return None
    expected = (canonical_quote("\n".join(lines[start:end])) for lines in (raw, hidden))
    if canonical_quote(finding.evidence) not in expected:
        return None
    return "\n".join(hidden[start:end]).strip()


def verify_source_evidence(finding, reviewed_target):
    return source_evidence(finding, reviewed_target) is not None


def display_target(target):
    #returns a readable project name without exposing absolute paths

    if not target:
        return "Not provided"

    path = Path(target)

    if path.is_absolute():
        return path.name

    return str(path)


def display_file_path(filename, reviewed_target):
    #displays a filename relative to the reviewed project

    if not filename:
        return "Not provided"

    path = Path(filename)

    #relative filenames can already be displayed safely
    if not path.is_absolute():
        return path.as_posix()

    if reviewed_target:
        target = Path(reviewed_target).resolve()

        #review can target either a file or a directory
        root = target if target.is_dir() else target.parent

        try:
            return path.resolve().relative_to(root).as_posix()
        except ValueError:
            #don't expose unrelated filesystem locations
            return "[outside reviewed target]"

    #without a known project root, display only the filename
    return path.name


def format_report(report):
    #converting aggregated findings into a readable text report

    counts = report["severity_counts"]
    sources = report["source_counts"]

    lines = [
        "AgentAudit Review Report",
        "========================",
        f"Reviewed: {display_text(display_target(report['metadata']['target']))}",
        f"Commit: {display_text(report['metadata']['commit'] or 'Not provided')}",
        f"Run time: {display_text(report['metadata']['run_time'] or 'Not provided')}",
        f"Decision: {display_text(report['metadata']['decision'])}",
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
                f"- {display_text(item['reviewer'])}/{display_text(item['tool'])}: {display_text(item['status'])}"
            )
    else:
        lines.append("- None")

    lines.extend(["", "Failed Tools:"])

    #reporting tool execution failures
    for failed in report["failed_tools"]:
        filename = failed.get("file")

        if filename:
            target = report["metadata"]["target"]

            if target and Path(filename).resolve() == Path(target).resolve():
                location = display_target(target)
            else:
                location = display_file_path(filename, target)
        else:
            location = "Unknown target"

        lines.append(
            f"- {display_text(failed['reviewer'])}/{display_text(failed['tool'])} "
            f"({display_text(location)}): "
            f"{display_text(failed['error'] or 'Unknown error')}"
        )
    if not report["failed_tools"]:
        lines.append("- None")

    lines.extend(["", "Disagreements:"])

    if not report["disagreements"]:
        lines.append("- None")

    for disagreement in report["disagreements"]:
        location = display_file_path(
            disagreement["file"],
            report["metadata"]["target"],
        )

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

        lines.append("- " + display_text(message))

    lines.extend(["", "Findings:"])

    if not report["groups"]:
        lines.append("- None")

    for index, group in enumerate(report["groups"], start=1):

        #using the first finding's message as the issue heading
        main_finding = group["reported_by"][0]

        location = display_text(
            display_file_path(
                group["file"],
                report["metadata"]["target"])
        )

        if group["line"] is not None:
            location += f":{group['line']}"

        lines.extend([
            "",
            f"{index}. [{group['severity'].upper()}] "
            f"{display_text(main_finding.message)}",
            f"   Location: {location}",
            "   Reported by:",
        ])

        #showing every source that reported this issue
        for finding in group["reported_by"]:
            lines.extend([
                f"   - Reviewer: {display_text(finding.reviewer)}; Tool: {display_text(finding.tool)}",
                f"     Source: {finding.source}",
                f"     Rule: {display_text(finding.rule_id)}",
                f"     Severity: {finding.severity.upper()}",
                f"     Message: {display_text(finding.message)}",
            ])

            if finding.evidence:
                verified = source_evidence(finding, report["metadata"]["target"])
                if verified is not None:
                    lines.append("     Evidence:")

                    for evidence_line in verified.split("\n"):
                        lines.append(f"        {escape_text(evidence_line)}")
                else:
                    lines.append(
                        "     Evidence: [unverified - source does not match or is unavailable]"
                    )

            if finding.ai_note:
                lines.append(
                    f"     AI note: {display_text(finding.ai_note)}"
                )

    return "\n".join(lines)



def sanitize_report_data(value, reviewed_target=None):
    #converts report data into a redacted, JSON-safe format

    #verifying source evidence before exporting a Finding
    if isinstance(value, Finding):
        cleaned = value.model_dump(mode="json")
        evidence = cleaned.pop("evidence")
        if value.evidence:
            verified = source_evidence(value, reviewed_target)
            evidence = verified if verified is not None else (
                "[unverified - source does not match or is unavailable]")
        cleaned = sanitize_report_data(cleaned, reviewed_target)
        cleaned["evidence"] = evidence
        return cleaned

    #converting pydantic objects while preserving nested Finding objects
    if isinstance(value, BaseModel):
        return sanitize_report_data(
            {
                name: getattr(value, name)
                for name in type(value).model_fields
            },
            reviewed_target,
        )

    #recursively sanitizing dictionaries
    if isinstance(value, dict):
        cleaned = {}

        for key, item in value.items():
            if key == "raw":
                continue

            #hiding absolute paths in file references
            if key == "file" and isinstance(item, (str, Path)):
                cleaned[key] = redact_secrets(
                    display_file_path(item, reviewed_target)
                )

            #hiding the full reviewed-project path
            elif key == "target" and isinstance(item, (str, Path)):
                cleaned[key] = redact_secrets(
                    display_target(item)
                )

            else:
                cleaned[str(key)] = sanitize_report_data(
                    item, reviewed_target
                )

        return cleaned

    #recursively sanitizing lists and tuples
    if isinstance(value, (list, tuple)):
        return [
            sanitize_report_data(item, reviewed_target)
            for item in value
        ]

    #redacting recognizable secrets
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, Path):
        return redact_secrets(str(value))
    if isinstance(value, (date, datetime)):
        return value.isoformat()

    return value



def export_report_json(report):
    #generates a redacted JSON version of the review report

    reviewed_target = report.get("metadata", {}).get("target")

    safe_report = sanitize_report_data(
        report,
        reviewed_target=reviewed_target,
    )

    return json.dumps(safe_report, indent=2)
