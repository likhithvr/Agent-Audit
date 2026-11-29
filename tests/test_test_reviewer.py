from pathlib import Path
from agentaudit.test_reviewer import review_tests


def test_reviewer_identifies_coverage_gap():
    #locating the sample banking application
    project = (
        Path(__file__).resolve().parents[1]
        / "examples"
        / "sample_bank"
    )

    #reviewing the application's tests and coverage
    result = review_tests(project)

    #existing tests should pass
    assert result["status"] == "passed"

    #but the reviewer should still identify a testing gap
    assert len(result["findings"]) == 1

    finding = result["findings"][0]

    assert finding["type"] == "coverage_gap"
    assert finding["file"] == "banking.py"
    assert finding["missing_lines"] == [5]
    assert [4, 5] in finding["missing_branches"]

    # Verify that the reviewer includes relevant source code
    assert "if amount < 0:" in finding["evidence"]
    assert 'raise ValueError("Withdrawal cannot be negative")' in finding["evidence"]


def test_reviewer_identifies_missing_tests(tmp_path):
    #creating a project containing source code but no tests
    file = tmp_path / "banking.py"
    file.write_text(
        "def deposit(balance, amount):\n"
        "    return balance + amount\n"
    )

    #reviewing the project
    result = review_tests(tmp_path)

    #verifying that no tests were discovered
    assert result["status"] == "no_tests"
    assert result["coverage_percent"] is None

    #verifying that the reviewer reports the problem
    assert len(result["findings"]) == 1
    assert result["findings"][0]["type"] == "no_tests"
    assert result["findings"][0]["severity"] == "high"

def test_reviewer_identifies_failing_tests(tmp_path):
    #creating a simple application
    code = tmp_path / "calculator.py"
    code.write_text(
        "def add(a, b):\n"
        "    return a + b\n"
    )

    #creating a test with an incorrect expectation
    test_file = tmp_path / "test_calculator.py"
    test_file.write_text(
        "from calculator import add\n\n"
        "def test_add():\n"
        "    assert add(2, 3) == 6\n"
    )

    #reviewing the application
    result = review_tests(tmp_path)

    #the application's tests should fail
    assert result["status"] == "failed"

    #the reviewer should report a test failure
    failures = [
        finding for finding in result["findings"]
        if finding["type"] == "test_failure"
    ]

    assert len(failures) == 1
    assert failures[0]["severity"] == "high"
    assert "1 failed" in failures[0]["evidence"]