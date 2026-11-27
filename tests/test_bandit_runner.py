from agentaudit.bandit_runner import run_bandit
import pytest

def test_bandit_detects_vulnerability(tmp_path):
    # temporary Python file containing unsafe code
    file = tmp_path / "vulnerable.py"

    file.write_text(
        'import subprocess\n'
        'def run(value):\n'
        '    subprocess.run("echo " + value, shell=True)\n',
        encoding="utf-8"
    )

    # scanning the file using the bandit function
    findings = run_bandit(str(file))

    # getting the IDs of all detected security issues
    rule_ids = [finding["test_id"] for finding in findings]

    # verifying that bandit detected the expected vulnerability
    assert "B602" in rule_ids



def test_bandit_scans_clean_code(tmp_path):
    # temporary Python file containing safe code
    file = tmp_path / "safe.py"

    file.write_text(
        'def add(a, b):\n'
        '    return a + b\n',
        encoding="utf-8"
    )

    #scanning the safe file
    findings = run_bandit(str(file))

    #make sure that no issues were detected
    assert findings == []

def test_bandit_invalid_file(tmp_path):
    #testing how bandit responds to a path pointing to a file that doesn't exist

    invalid_file = tmp_path / "nonexistent.py"

    with pytest.raises(FileNotFoundError):
        run_bandit(str(invalid_file))