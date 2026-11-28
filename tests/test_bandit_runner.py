from agentaudit import bandit_runner
from agentaudit.bandit_runner import run_bandit
import pytest
import subprocess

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

def test_bandit_handles_option_like_filename(tmp_path, monkeypatch):
    # vulnerable code in a file beginning with "-o"

    file = tmp_path / "-ooutput.py"
    file.write_text(
        'import subprocess\nsubprocess.run("echo hello", shell=True)\n',
        encoding="utf-8"
    )

    # another file that must not be overwritten
    other_file = tmp_path / "output.py"
    other_file.write_text("original content", encoding="utf-8")

    #making the unusual filename a relative path
    monkeypatch.chdir(tmp_path)

    findings = run_bandit(file.name)
    rule_ids = [finding["test_id"] for finding in findings]

    assert "B602" in rule_ids
    assert other_file.read_text(encoding="utf-8") == "original content"

def test_bandit_scans_excluded_path_patterns(tmp_path):
    #creating a directory and filename containing "CVS"
    folder = tmp_path / "risk"
    folder.mkdir()

    file = folder / "CVSS_score.py"
    file.write_text(
        'import subprocess\nsubprocess.run("echo hello", shell=True)\n',
        encoding="utf-8"
    )

    findings = run_bandit(str(file))
    rule_ids = [finding["test_id"] for finding in findings]

    assert "B602" in rule_ids

def test_bandit_ignores_nosec_comments(tmp_path):
    #creating vulnerable code with a suppression comment
    file = tmp_path / "suppressed.py"
    file.write_text(
        'import subprocess\n'
        'subprocess.run("echo hello", shell=True)  # nosec B602\n',
        encoding="utf-8"
    )

    findings = run_bandit(str(file))
    rule_ids = [finding["test_id"] for finding in findings]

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

def test_bandit_syntax_error(tmp_path):
    #testing if it handles syntax errors correctly
    file = tmp_path / "broken.py"
    file.write_text(
        "def broken(:\n    pass\n",
        encoding="utf-8")

    with pytest.raises(RuntimeError, match="Scan errors"):
        run_bandit(str(file))

def test_bandit_internal_error(tmp_path):
    #testing if it handles internal errors correctly
    file = tmp_path / "crash.py"
    file.write_text(
        'import subprocess\n'
        'subprocess.run("echo hello", shell=True, env={[]})\n',
        encoding="utf-8"
    )

    with pytest.raises(RuntimeError, match="Scan errors"):
        run_bandit(str(file))

def test_bandit_not_installed(tmp_path, monkeypatch):
    #testing how bandit not installed errors are handled
    file = tmp_path / "safe.py"
    file.write_text("x = 1\n")

    def fake_run(*args, **kwargs):
        raise FileNotFoundError("Bandit not found")

    monkeypatch.setattr(bandit_runner.subprocess, "run", fake_run)

    with pytest.raises(RuntimeError, match="not installed"):
        run_bandit(str(file))

def test_bandit_timeout(tmp_path, monkeypatch):
    #testing how bandit timeouts are handled
    file = tmp_path / "safe.py"
    file.write_text("x = 1\n")

    def fake_run(*args, **kwargs):
        raise subprocess.TimeoutExpired("bandit", 60)

    monkeypatch.setattr(bandit_runner.subprocess, "run", fake_run)

    with pytest.raises(RuntimeError, match="timed out"):
        run_bandit(str(file))

def test_bandit_invalid_json(tmp_path, monkeypatch):
    #testing to make sure invalid JSON isn't accepted
    file = tmp_path / "safe.py"
    file.write_text("x = 1\n")

    def fake_run(*args, **kwargs):
        return subprocess.CompletedProcess(
            args=["bandit"],
            returncode=0,
            stdout="not valid json",
            stderr=""
        )

    monkeypatch.setattr(bandit_runner.subprocess, "run", fake_run)

    with pytest.raises(RuntimeError, match="invalid JSON"):
        run_bandit(str(file))