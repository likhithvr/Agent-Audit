from pathlib import Path
from agentaudit.test_runner import run_tests
import subprocess
from agentaudit import test_runner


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