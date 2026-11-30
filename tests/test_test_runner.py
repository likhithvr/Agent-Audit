from pathlib import Path
from agentaudit.test_runner import run_tests
import subprocess
from agentaudit import test_runner
import pytest


def test_runner_collects_coverage():
    #locating sample banking application
    project = (
        Path(__file__).resolve().parents[1]
        / "examples"
        / "sample_bank"
    )

    #running the application's tests and collecting coverage
    result = run_tests(project)

    #verifying the application's tests passed
    assert result["exit_code"] == 0
    assert "2 passed" in result["stdout"]

    #verifying the known testing gap was detected
    banking = result["files"]["banking.py"]

    assert banking["coverage_percent"] == 80.0
    assert banking["missing_lines"] == [5]
    assert [4, 5] in banking["missing_branches"]

def test_runner_handles_failing_tests(tmp_path):
    #creating a temporary application
    code = tmp_path / "calculator.py"
    code.write_text(
        "def add(a, b):\n"
        "    return a + b\n"
    )

    #creating a test with an intentionally incorrect expectation
    test_file = tmp_path / "test_calculator.py"
    test_file.write_text(
        "from calculator import add\n\n"
        "def test_add():\n"
        "    assert add(2, 3) == 6\n"
    )

    #running the temporary application's tests
    result = run_tests(tmp_path)

    #verifying that the runner reports the failed test
    assert result["exit_code"] == 1
    assert "1 failed" in result["stdout"]

    #verifying that coverage was still collected
    assert "calculator.py" in result["files"]

def test_runner_handles_no_tests(tmp_path):
    #creating an application containing no tests
    code = tmp_path / "banking.py"
    code.write_text(
        "def deposit(balance, amount):\n"
        "    return balance + amount\n"
    )

    #running the application's nonexistent test suite
    result = run_tests(tmp_path)

    #verifying that the runner identifies the absence of tests
    assert result["exit_code"] == 5
    assert result["status"] == "no_tests"
    assert result["coverage_percent"] is None
    assert result["files"] == {}

def test_runner_preserves_results_when_coverage_fails(monkeypatch):
    project = (
        Path(__file__).resolve().parents[1]
        / "examples"
        / "sample_bank"
    )

    #saving the real subprocess function
    real_run = subprocess.run

    def fake_run(command, **kwargs):
        #simulating a failure when generating the JSON report
        if "json" in command:
            return subprocess.CompletedProcess(
                command,
                returncode=2,
                stdout="",
                stderr="Simulated coverage failure"
            )

        #allowing pytest to execute normally
        return real_run(command, **kwargs)

    monkeypatch.setattr(test_runner.subprocess, "run", fake_run)

    result = test_runner.run_tests(project)

    #pytest results should remain available
    assert result["status"] == "passed"
    assert "2 passed" in result["stdout"]

    #coverage failed, but its error was preserved
    assert result["coverage_percent"] is None
    assert result["files"] == {}
    assert "Simulated coverage failure" in result["coverage_error"]

def test_runner_detects_hidden_uncovered_code(tmp_path):
    #creating a Python file containing a coverage exclusion
    source = tmp_path / "banking.py"
    source.write_text(
        "def withdraw(amount):\n"
        "    if amount < 0:\n"
        "        raise ValueError('Negative amount')  # pragma: no cover\n"
        "    return amount\n"
    )

    #testing only the successful withdrawal path
    test_file = tmp_path / "test_banking.py"
    test_file.write_text(
        "from banking import withdraw\n\n"
        "def test_positive_withdrawal():\n"
        "    assert withdraw(50) == 50\n"
    )

    #creating a folder without __init__.py
    extra_folder = tmp_path / "extra"
    extra_folder.mkdir()

    #this file is never imported or executed
    unused_file = extra_folder / "unused.py"
    unused_file.write_text(
        "def unused_function():\n"
        "    return 100\n"
    )

    result = run_tests(tmp_path)

    assert result["status"] == "passed"

    #pragma must not hide the untested validation
    banking_coverage = result["files"]["banking.py"]
    assert 3 in banking_coverage["missing_lines"]

    #unimported file must also appear in the report
    assert "extra/unused.py" in result["files"]

    unused_coverage = result["files"]["extra/unused.py"]
    assert unused_coverage["missing_lines"]

def test_runner_detects_when_pytest_never_started(tmp_path, monkeypatch):

    #simulating coverage failing before pytest can generate XML
    def fake_run(command, **kwargs):
        return subprocess.CompletedProcess(
            command,
            returncode=1,
            stdout="Coverage failed before pytest started",
            stderr="",
        )

    monkeypatch.setattr(test_runner.subprocess, "run", fake_run)

    with pytest.raises(RuntimeError, match="JUnit XML"):
        test_runner.run_tests(tmp_path)

def test_runner_does_not_inherit_secret_environment_variables(tmp_path, monkeypatch):
    #simulating a secret in the parent environment
    monkeypatch.setenv(
        "AGENTAUDIT_SAMPLE_SECRET",
        "fake-secret-for-testing"
    )

    #creating a simple application module
    app_file = tmp_path / "app.py"
    app_file.write_text(
        "def get_value():\n"
        "    return 42\n"
    )

    #creating a test that checks the child's environment
    test_file = tmp_path / "test_environment.py"

    test_file.write_text(
        "import os\n"
        "from app import get_value\n\n"
        "def test_secret_not_available():\n"
        "    assert 'AGENTAUDIT_SAMPLE_SECRET' not in os.environ\n"
        "    assert get_value() == 42\n"
    )

    result = run_tests(tmp_path)

    #verifying that pytest ran successfully
    assert result["status"] == "passed"
    assert result["exit_code"] == 0

    #coverage should now have application code to analyze
    assert result["coverage_error"] is None
    assert "app.py" in result["files"]


def test_runner_filters_test_files_correctly(tmp_path):

    #creating a project inside a directory called "tests"
    project = tmp_path / "tests"
    project.mkdir()

    #application code that SHOULD appear in coverage
    app_file = project / "calculator.py"
    app_file.write_text(
        "def add(a, b):\n"
        "    return a + b\n"
    )

    #test file using the test_*.py convention
    test_file = project / "test_calculator.py"
    test_file.write_text(
        "from calculator import add\n\n"
        "def test_add():\n"
        "    assert add(2, 3) == 5\n"
    )

    #file using the *_test.py convention
    other_test_file = project / "helper_test.py"
    other_test_file.write_text(
        "def unused_helper():\n"
        "    return 42\n"
    )

    result = run_tests(project)

    assert result["status"] == "passed"
    assert result["coverage_error"] is None

    #application code must be included
    assert "calculator.py" in result["files"]

    #test files must be excluded from coverage reporting
    assert "test_calculator.py" not in result["files"]
    assert "helper_test.py" not in result["files"]


def test_runner_redacts_secrets_from_output(tmp_path):
    #creating a simple application
    app_file = tmp_path / "app.py"
    app_file.write_text(
        "def get_value():\n"
        "    return 42\n"
    )

    #creating a failing test that prints a fake password
    test_file = tmp_path / "test_app.py"
    test_file.write_text(
        "from app import get_value\n\n"
        "def test_failure():\n"
        "    print('DATABASE_PASSWORD=fake-secret-123')\n"
        "    assert get_value() == 0\n"
    )

    result = run_tests(tmp_path)

    #pytest should report a genuine test failure
    assert result["status"] == "failed"
    assert result["exit_code"] == 1

    #runner itself must not expose the secret
    assert "fake-secret-123" not in result["stdout"]
    assert "fake-secret-123" not in result["stderr"]
    assert "[REDACTED]" in result["stdout"]

