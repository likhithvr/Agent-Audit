from pathlib import Path
from agentaudit.test_reviewer import review_tests
from agentaudit import test_reviewer


def test_reviewer_identifies_coverage_gap():
    project = (
        Path(__file__).resolve().parents[1]
        / "examples"
        / "sample_bank"
    )

    pytest_result, coverage_result = review_tests(project)

    #both tools should complete successfully
    assert pytest_result.status == "completed"
    assert coverage_result.status == "completed"

    #the existing banking tests pass
    assert pytest_result.findings == ()

    #coverage should identify the missing branch
    assert len(coverage_result.findings) == 1

    finding = coverage_result.findings[0]

    assert finding.rule_id == "COVERAGE_GAP"
    assert finding.file == "banking.py"
    assert finding.line == 4
    assert finding.raw["missing_lines"] == [5]
    assert [4, 5] in finding.raw["missing_branches"]

    #verifying that source-code evidence is included
    assert "if amount < 0:" in finding.evidence
    assert 'raise ValueError("Withdrawal cannot be negative")' in finding.evidence


def test_reviewer_identifies_missing_tests(tmp_path):
    file = tmp_path / "banking.py"
    file.write_text(
        "def deposit(balance, amount):\n"
        "    return balance + amount\n"
    )

    pytest_result, coverage_result = review_tests(tmp_path)

    #pytest ran, but discovered no tests
    assert pytest_result.status == "completed"
    assert len(pytest_result.findings) == 1
    assert pytest_result.findings[0].rule_id == "NO_TESTS"
    assert pytest_result.findings[0].severity == "high"

    #coverage is unavailable because no tests ran
    assert coverage_result.status == "failed"
    assert "no tests" in coverage_result.error.lower()


def test_reviewer_identifies_failing_tests(tmp_path):
    code = tmp_path / "calculator.py"
    code.write_text(
        "def add(a, b):\n"
        "    return a + b\n"
    )

    test_file = tmp_path / "test_calculator.py"
    test_file.write_text(
        "from calculator import add\n\n"
        "def test_add():\n"
        "    assert add(2, 3) == 6\n"
    )

    pytest_result, coverage_result = review_tests(tmp_path)

    #pytest completed even though the application's test failed
    assert pytest_result.status == "completed"

    assert len(pytest_result.findings) == 1

    finding = pytest_result.findings[0]

    assert finding.rule_id == "TEST_FAILURE"
    assert finding.severity == "high"
    assert "1 failed" in finding.evidence

    #coverage should still be available after an assertion failure
    assert coverage_result.status == "completed"

def test_reviewer_preserves_pytest_when_coverage_fails(tmp_path, monkeypatch):

    # Simulate test execution succeeding but coverage reporting failing
    def fake_run_tests(project_path):
        return {
            "exit_code": 0,
            "status": "passed",
            "stdout": "2 passed in 0.01s",
            "stderr": "",
            "coverage_percent": None,
            "files": {},
            "coverage_error": "Simulated coverage failure",
        }

    # Replace the real runner with our simulated results
    monkeypatch.setattr(test_reviewer, "run_tests", fake_run_tests)

    pytest_result, coverage_result = review_tests(tmp_path)

    # Pytest completed successfully
    assert pytest_result.status == "completed"
    assert pytest_result.tool == "pytest"
    assert pytest_result.findings == ()

    # Coverage failed, but its failure was preserved
    assert coverage_result.status == "failed"
    assert coverage_result.tool == "coverage"
    assert "Simulated coverage failure" in coverage_result.error


def test_reviewer_identifies_all_skipped_tests(tmp_path):

    #creating application code
    source = tmp_path / "banking.py"
    source.write_text(
        "def withdraw(balance, amount):\n"
        "    return balance - amount\n"
    )

    #creating a test that pytest will skip
    test_file = tmp_path / "test_banking.py"
    test_file.write_text(
        "import pytest\n"
        "from banking import withdraw\n\n"
        "@pytest.mark.skip(reason='Not implemented yet')\n"
        "def test_withdrawal():\n"
        "    assert withdraw(100, 20) == 80\n"
    )

    pytest_result, coverage_result = review_tests(tmp_path)

    #pytest executed, even though every test was skipped
    assert pytest_result.status == "completed"

    #agentaudit must identify the missing passing tests
    assert len(pytest_result.findings) == 1

    finding = pytest_result.findings[0]

    assert finding.rule_id == "ALL_TESTS_SKIPPED"
    assert finding.severity == "high"
    assert finding.raw["passed_tests"] == 0
    assert finding.raw["skipped_tests"] == 1
