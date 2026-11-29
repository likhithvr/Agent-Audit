from agentaudit.test_runner import run_tests
from pathlib import Path

def get_source_evidence(project_path, filename, line_numbers):
    #reads specific lines of source code as evidence

    project = Path(project_path).resolve()
    file_path = (project / filename).resolve()

    #make sure to read files inside the supplied project
    if not file_path.is_relative_to(project) or not file_path.is_file():
        return ""

    try:
        lines = file_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError):
        return ""

    evidence = []

    for number in sorted(set(line_numbers)):
        if 1 <= number <= len(lines):
            evidence.append(f"{number}: {lines[number - 1]}")

    return "\n".join(evidence)


def review_tests(project_path):
    #reviewing a project's test execution and coverage results

    results = run_tests(project_path)
    findings = []

    #identifying projects with no tests
    if results["status"] == "no_tests":
        findings.append({
            "type": "no_tests",
            "severity": "high",
            "message": "No pytest tests were discovered."
        })

    #identifying applications with failing tests
    if results["status"] == "failed":
        findings.append({
            "type": "test_failure",
            "severity": "high",
            "message": "The project's test suite did not pass.",
            "evidence": results["stdout"]
        })

    #identifying source files containing uncovered code
    for filename, data in results["files"].items():
        if data["missing_lines"] or data["missing_branches"]:

            #including missing lines and the conditions leading to them
            relevant_lines = data["missing_lines"] + [start for start, end in data["missing_branches"]]

            evidence = get_source_evidence(
            project_path,
            filename,
            relevant_lines)
            
            findings.append({
                "type": "coverage_gap",
                "severity": "medium",
                "file": filename,
                "coverage_percent": data["coverage_percent"],
                "missing_lines": data["missing_lines"],
                "missing_branches": data["missing_branches"],
                "message": "Some code paths were not exercised by the tests.",
                "evidence": evidence
            })

    return {
        "status": results["status"],
        "coverage_percent": results["coverage_percent"],
        "findings": findings
    }