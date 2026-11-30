from pathlib import Path
import subprocess
import sys
import json
import os
import tempfile
import xml.etree.ElementTree as ET
from agentaudit.redaction import redact_secrets


def coverage_percentage(value):
    if type(value) not in (int, float) or not 0 <= value <= 100:
        raise ValueError("Coverage percentage must be a finite number between 0 and 100")
    return value


def valid_branch(branch):
    # Negative destinations represent function exits in coverage.py.
    return (isinstance(branch, list) and len(branch) == 2
            and type(branch[0]) is int and branch[0] >= 1 and type(branch[1]) is int)


def coverage_data(report_file):
    report = json.loads(report_file.read_text(encoding="utf-8"))
    total = coverage_percentage(report["totals"]["percent_covered"])
    if not isinstance(report["files"], dict):
        raise ValueError("Coverage files must be an object")
    files = {}
    for filename, data in report["files"].items():
        if not filename:
            raise ValueError("Coverage file name must not be empty")
        missing_lines, branches = data["missing_lines"], data["missing_branches"]
        if not isinstance(missing_lines, list) or any(type(line) is not int or line < 1 for line in missing_lines):
            raise ValueError("Coverage missing lines must be positive integers")
        if not isinstance(branches, list) or any(not valid_branch(branch) for branch in branches):
            raise ValueError("Coverage missing branches must contain source/destination pairs")
        files[filename] = {
            "coverage_percent": coverage_percentage(data["summary"]["percent_covered"]),
            "missing_lines": missing_lines, "missing_branches": branches}
    return total, files


def run_tests(project_path):
    #running a project's tests and collecting coverage information

    project = Path(project_path).resolve()

    if not project.is_dir():
        raise ValueError(f"Invalid project directory: {project_path}")

    #storing temporary coverage files outside the target project
    with tempfile.TemporaryDirectory() as temp_dir:
        coverage_file = Path(temp_dir) / ".coverage"
        report_file = Path(temp_dir) / "coverage.json"
        junit_file = Path(temp_dir) / "pytest_results.xml"

         #using our own coverage settings instead of the project's
        rc_file = Path(temp_dir) / ".coveragerc"

        rc_file.write_text(
            "[run]\n"
            "[report]\n"
            "exclude_lines =\n"
            "    (?!x)x\n"
            "include_namespace_packages = true\n",
            encoding="utf-8",
        )

        env = {
            key: os.environ[key]
            for key in ("PATH", "HOME", "TMPDIR", "SYSTEMROOT")
            if key in os.environ}

        env["COVERAGE_FILE"] = str(coverage_file)

        #running pytest while measuring statement and branch coverage
        result = subprocess.run(
            [
                sys.executable,
                "-m", "coverage",
                "run",
                f"--rcfile={rc_file}",
                "--branch",
                "--source=.",
                "-m", "pytest",
                "-q",
                f"--junitxml={junit_file}"
            ],
            cwd=project,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
        )

        #removing recognizable secrets from captured test output
        stdout = redact_secrets(result.stdout)
        stderr = redact_secrets(result.stderr)

        if result.returncode == 5:
            return {
            "exit_code": 5,
            "status": "no_tests",
            "stdout": stdout,
            "stderr": stderr,
            "coverage_percent": None,
            "files": {},
            "passed_tests": 0,
            "skipped_tests": 0,
            }

        if result.returncode not in (0, 1):
            raise RuntimeError(
                f"Test execution failed: {stderr or stdout}")
        
        #exit codes 0 and 1 are only trustworthy if pytest ran
        if not junit_file.is_file():
            raise RuntimeError(
                "Pytest did not generate a JUnit XML report. "
                "Test execution may not have started."
            )
        
        #reading the individual pytest test results
        try:
            xml_root = ET.parse(junit_file).getroot()
        except ET.ParseError as error:
            raise RuntimeError(
                f"Invalid pytest JUnit XML: {error}"
            ) from error

        test_cases = list(xml_root.iter("testcase"))

        if not test_cases:
            raise RuntimeError(
                "Pytest reported no test cases in its JUnit XML."
            )

        #counting tests that actually passed
        passed_tests = sum(
            not any(
                case.find(tag) is not None
                for tag in ("failure", "error", "skipped")
            )
            for case in test_cases
        )

        skipped_tests = sum(
            case.find("skipped") is not None
            for case in test_cases
        )

        # Pytest has finished and its XML was validated. A later coverage
        # problem must not discard its output, result or skip/pass counts.
        outcome = {
            "exit_code": result.returncode,
            "status": "passed" if result.returncode == 0 else "failed",
            "stdout": stdout, "stderr": stderr,
            "coverage_percent": None, "files": {}, "coverage_error": None,
            "passed_tests": passed_tests, "skipped_tests": skipped_tests,
        }

        try:
            #generating a JSON report, excluding the test files themselves
            coverage_result = subprocess.run(
                [
                    sys.executable, "-m", "coverage", "json",
                    f"--rcfile={rc_file}", "-o", str(report_file),
                    "--omit=test_*.py,*/test_*.py,*_test.py,*/*_test.py,conftest.py,*/conftest.py,tests/*",
                ],
                cwd=project, env=env, capture_output=True, text=True,
                encoding="utf-8", errors="replace", timeout=30,
            )
            if coverage_result.returncode != 0:
                raise RuntimeError(coverage_result.stderr or coverage_result.stdout
                                   or "Coverage report could not be generated")
            outcome["coverage_percent"], outcome["files"] = coverage_data(report_file)
        except Exception as error:
            outcome["coverage_error"] = redact_secrets(f"{type(error).__name__}: {error}")
        return outcome
