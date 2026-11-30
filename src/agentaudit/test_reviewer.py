from agentaudit.test_runner import run_tests
from pathlib import Path
from agentaudit.findings import Finding, ReviewResult
from agentaudit.redaction import HIDDEN, REDACTED, hide_in_source, redact_secrets

# folders that hold installed packages and caches, not the project's own code
IGNORED_FOLDERS = {"venv", "env", "node_modules", "__pycache__"}


def project_secrets(project):
    #secrets typed into the code, so that output which repeats them can be hidden
    values = set()

    for path in Path(project).rglob("*.py"):
        folders = path.relative_to(project).parts[:-1]
        if any(name.startswith(".") or name in IGNORED_FOLDERS for name in folders):
            continue
        try:
            values |= hide_in_source(path)[1]
        except (OSError, SyntaxError, ValueError, RecursionError):
            continue

    return values


def hide_output(text, values):
    if not text:
        return text

    #very short values are left to the text filter, which looks at their names
    for value in sorted(values, key=len, reverse=True):
        if len(value) >= 4:
            text = text.replace(value, REDACTED)

    return redact_secrets(text)

def get_source_evidence(project_path, filename, line_numbers):
    #reads specific lines of source code as evidence

    project = Path(project_path).resolve()
    file_path = (project / filename).resolve()

    #make sure to read files inside the supplied project
    if not file_path.is_relative_to(project) or not file_path.is_file():
        return ""

    try:
        # Match Python/coverage line numbers: a form feed is not a new line.
        # Secrets are hidden by reading the code, which knows more names than text does.
        lines = hide_in_source(file_path)[0].replace(HIDDEN, REDACTED).split("\n")
    except (OSError, SyntaxError, ValueError, RecursionError):
        return ""

    evidence = []

    for number in sorted(set(line_numbers)):
        if 1 <= number <= len(lines):
            evidence.append(f"{number}: {lines[number - 1]}")

    return "\n".join(evidence)


def review_tests(project_path):
    #reviewing a project's tests and returning standardized tool results

    project = str(Path(project_path).resolve())
    secrets = project_secrets(project)

    #running pytest and coverage together, only once
    try:
        results = run_tests(project)
    except Exception as error:
        message = hide_output(f"{type(error).__name__}: {error}", secrets)

        #no trustworthy results are available from either tool
        return [
            ReviewResult(
                reviewer="testing",
                tool="pytest",
                status="failed",
                file=project,
                error=message,
            ),
            ReviewResult(
                reviewer="testing",
                tool="coverage",
                status="failed",
                file=project,
                error=message,
            ),
        ]

    # -----------------------------
    # PYTEST FINDINGS
    # -----------------------------

    pytest_findings = []

    if results["status"] == "no_tests":
        pytest_findings.append(Finding(
            reviewer="testing",
            tool="pytest",
            rule_id="NO_TESTS",
            severity="high",
            message="No pytest tests were discovered.",
            file=project,
        ))

    elif results["status"] == "failed":
        pytest_findings.append(Finding(
            reviewer="testing",
            tool="pytest",
            rule_id="TEST_FAILURE",
            severity="high",
            message="The project's test suite did not pass.",
            file=project,
            evidence=hide_output(results["stdout"], secrets),
            raw={"exit_code": results["exit_code"]},
        ))
    
    elif (
        results["status"] == "passed"
        and results.get("passed_tests") == 0
        and results.get("skipped_tests", 0) > 0):
        pytest_findings.append(Finding(
            reviewer="testing",
            tool="pytest",
            rule_id="ALL_TESTS_SKIPPED",
            severity="high",
            message="All discovered tests were skipped. No tests passed.",
            file=project,
            raw={
                "passed_tests": results["passed_tests"],
                "skipped_tests": results["skipped_tests"]},
        ))

     #warning when some tests passed but others were skipped
    if (
        results.get("passed_tests", 0) > 0
        and results.get("skipped_tests", 0) > 0
    ):
        pytest_findings.append(Finding(
            reviewer="testing",
            tool="pytest",
            rule_id="SOME_TESTS_SKIPPED",
            severity="medium",
            message="Some tests were skipped during execution.",
            file=project,
            raw={
                "passed_tests": results["passed_tests"],
                "skipped_tests": results["skipped_tests"],
            },
        ))


    pytest_result = ReviewResult(
        reviewer="testing",
        tool="pytest",
        status="completed",
        file=project,
        findings=tuple(pytest_findings),
    )

    # -----------------------------
    # COVERAGE FINDINGS
    # -----------------------------

    coverage_findings = []
    coverage_error = hide_output(results.get("coverage_error"), secrets)

    if results["status"] == "no_tests":
        coverage_error = "Coverage unavailable: no tests were collected."

    if coverage_error is None and results["coverage_percent"] is None:
        coverage_error = "Coverage results are unavailable."

    if coverage_error is None:
        for filename, data in results["files"].items():
            missing_lines = data["missing_lines"]
            missing_branches = data["missing_branches"]

            if not missing_lines and not missing_branches:
                continue

            relevant_lines = missing_lines + [
                start for start, end in missing_branches
            ]

            evidence = get_source_evidence(
                project,
                filename,
                relevant_lines,
            )

            evidence = redact_secrets(evidence)

            line = (
                missing_branches[0][0]
                if missing_branches
                else missing_lines[0]
            )

            coverage_findings.append(Finding(
                reviewer="testing",
                tool="coverage",
                rule_id="COVERAGE_GAP",
                severity="medium",
                message="Some code paths were not exercised by the tests.",
                file=filename,
                line=line,
                evidence=evidence,
                raw={
                    "coverage_percent": data["coverage_percent"],
                    "missing_lines": missing_lines,
                    "missing_branches": missing_branches,
                },
            ))

    coverage_result = ReviewResult(
        reviewer="testing",
        tool="coverage",
        status="failed" if coverage_error else "completed",
        file=project,
        findings=tuple(coverage_findings),
        error=coverage_error,
    )

    return [pytest_result, coverage_result]
