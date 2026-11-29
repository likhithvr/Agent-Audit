from pathlib import Path
import subprocess
import sys
import json
import os
import tempfile


def run_tests(project_path):
    #running a project's tests and collecting coverage information

    project = Path(project_path).resolve()

    if not project.is_dir():
        raise ValueError(f"Invalid project directory: {project_path}")

    #storing temporary coverage files outside the target project
    with tempfile.TemporaryDirectory() as temp_dir:
        coverage_file = Path(temp_dir) / ".coverage"
        report_file = Path(temp_dir) / "coverage.json"

        env = os.environ.copy()
        env["COVERAGE_FILE"] = str(coverage_file)

        #running pytest while measuring statement and branch coverage
        result = subprocess.run(
            [
                sys.executable,
                "-m", "coverage",
                "run",
                "--branch",
                "--source=.",
                "-m", "pytest",
                "-q",
            ],
            cwd=project,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )

        if result.returncode == 5:
            return {
            "exit_code": 5,
            "status": "no_tests",
            "stdout": result.stdout,
            "stderr": result.stderr,
            "coverage_percent": None,
            "files": {},}

        if result.returncode not in (0, 1):
            raise RuntimeError(
                f"Test execution failed: {result.stderr or result.stdout}")

        #generating a JSON report, excluding the test files themselves
        coverage_result = subprocess.run(
            [
                sys.executable,
                "-m", "coverage",
                "json",
                "-o", str(report_file),
                "--omit=*/test_*.py,*/tests/*",
            ],
            cwd=project,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )

        if coverage_result.returncode != 0:
            return {
                "exit_code": result.returncode,
                "status": "passed" if result.returncode == 0 else "failed",
                "stdout": result.stdout,
                "stderr": result.stderr,
                "coverage_percent": None,
                "files": {},
                "coverage_error": (
                coverage_result.stderr
                or coverage_result.stdout
                or "Coverage report could not be generated"),
            }

        #reading the generated coverage report
        report = json.loads(report_file.read_text(encoding="utf-8"))

    #extracting the coverage information for each source file
    files = {}

    for filename, data in report["files"].items():
        files[filename] = {
            "coverage_percent": data["summary"]["percent_covered"],
            "missing_lines": data["missing_lines"],
            "missing_branches": data["missing_branches"],
        }

    return {
        "exit_code": result.returncode,
        "status": "passed" if result.returncode == 0 else "failed",
        "stdout": result.stdout,
        "stderr": result.stderr,
        "coverage_percent": report["totals"]["percent_covered"],
        "files": files,
        "coverage_error": None,
    }