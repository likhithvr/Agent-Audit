from agentaudit import semgrep_runner
from agentaudit.semgrep_runner import run_semgrep
import json
import os
import subprocess
import pytest

# these two tests rely on Unix file permissions and shell scripts
unix_only = pytest.mark.skipif(os.name == "nt", reason="needs macOS or Linux")

# temporary Python code containing unsafe SQL
UNSAFE_CODE = (
    'def find(cursor, account_id):\n'
    '    cursor.execute(f"SELECT * FROM accounts WHERE id = {account_id}")\n'
)


def write_file(folder, name, text):
    file = folder / name
    file.write_text(text, encoding="utf-8")
    return file


def test_semgrep_detects_vulnerability(tmp_path):
    file = write_file(tmp_path, "vulnerable.py", UNSAFE_CODE)

    # scanning the file using the semgrep function
    findings = run_semgrep(str(file))

    # getting the IDs of all detected security issues
    rule_ids = [finding["check_id"] for finding in findings]

    # verifying that semgrep detected only the expected vulnerability
    assert rule_ids == ["sql-string-formatting"]
    assert findings[0]["start"]["line"] == 2


def test_semgrep_scans_clean_code(tmp_path):
    file = write_file(tmp_path, "safe.py", "def add(a, b):\n    return a + b\n")

    #make sure that no issues were detected
    assert run_semgrep(str(file)) == []


def test_semgrep_invalid_file(tmp_path):
    #a path pointing to a file that doesn't exist
    with pytest.raises(FileNotFoundError):
        run_semgrep(str(tmp_path / "nonexistent.py"))


def test_semgrep_rejects_directory(tmp_path):
    with pytest.raises(ValueError):
        run_semgrep(str(tmp_path))


def test_semgrep_syntax_error_is_not_clean(tmp_path):
    #semgrep itself reports no findings and no errors for broken Python
    file = write_file(tmp_path, "broken.py", "def broken(:\n    pass\n")

    with pytest.raises(RuntimeError, match="not valid Python"):
        run_semgrep(str(file))


def test_semgrep_skipped_file_is_not_clean(tmp_path):
    #semgrep skips files without a Python extension and still exits successfully
    file = write_file(tmp_path, "notes.txt", UNSAFE_CODE)

    with pytest.raises(RuntimeError, match="did not scan"):
        run_semgrep(str(file))


def test_semgrep_ignores_nosemgrep_comments(tmp_path):
    #code under review must not be able to hide its own findings
    code = UNSAFE_CODE.rstrip("\n") + "  # nosemgrep\n"
    file = write_file(tmp_path, "silenced.py", code)

    assert len(run_semgrep(str(file))) == 1


@pytest.mark.parametrize("name", ["-starts-with-hyphen.py", "has spaces.py"])
def test_semgrep_handles_unusual_file_names(tmp_path, monkeypatch, name):
    write_file(tmp_path, name, UNSAFE_CODE)
    monkeypatch.chdir(tmp_path)

    #a relative name must be treated as a file, not as a command option
    assert len(run_semgrep(name)) == 1


@pytest.mark.parametrize("content, message", [
    # an unusual encoding lets python run code that semgrep reads as a comment
    (b'# coding: utf-7\nx=1 #+AAo-cursor.execute(f"SELECT * FROM t WHERE id = +AHs-x+AH0-")\n', "encoding"),
    (b'# coding: raw_unicode_escape\n#\\u000acursor.execute(f"SELECT * FROM t WHERE id = {x}")\n', "encoding"),
    # python ends a line at a lone carriage return and semgrep does not
    (b'# note\rcursor.execute(f"SELECT * FROM t WHERE id = {x}")\n', "line endings"),
    # python treats the full-width letter as a normal "e" and semgrep does not
    ('cursor.\uff45xecute(f"SELECT * FROM t WHERE id = {x}")\n'.encode(), "look-alike"),
    # too deeply nested for python to parse
    (b"x = " + b"1+" * 100000 + b"1\n", "not valid Python"),
])
def test_semgrep_hidden_code_is_not_clean(tmp_path, content, message):
    file = tmp_path / "hidden.py"
    file.write_bytes(content)

    with pytest.raises(RuntimeError, match=message):
        run_semgrep(str(file))


def test_semgrep_accepts_windows_line_endings_and_unicode_text(tmp_path):
    file = tmp_path / "windows.py"
    code = "# caf\u00e9 ledger\r\n" + UNSAFE_CODE.replace("\n", "\r\n")
    file.write_bytes(code.encode("utf-8"))

    assert len(run_semgrep(str(file))) == 1


@unix_only
def test_semgrep_unreadable_file(tmp_path):
    file = write_file(tmp_path, "locked.py", "x = 1\n")
    file.chmod(0)

    with pytest.raises(RuntimeError, match="cannot be read"):
        run_semgrep(str(file))


@unix_only
def test_semgrep_output_that_is_not_text(tmp_path, monkeypatch):
    file = write_file(tmp_path, "safe.py", "x = 1\n")
    #a stand-in semgrep program that prints an invalid byte
    program = write_file(tmp_path, "semgrep", "#!/bin/sh\nprintf '\\377'\n")
    program.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))

    with pytest.raises(RuntimeError, match="unexpected output"):
        run_semgrep(str(file))


def test_semgrep_broken_rules_fail_the_scan(tmp_path):
    file = write_file(tmp_path, "safe.py", "x = 1\n")
    rules = write_file(tmp_path, "rules.yml", "rules:\n  - id: incomplete\n")

    with pytest.raises(RuntimeError, match="Semgrep failed"):
        run_semgrep(str(file), rules=rules)


def fake_semgrep(monkeypatch, stdout="", returncode=0, error=None):
    # replaces the real semgrep process so failures can be tested reliably
    def run(command, **options):
        if error:
            raise error
        return subprocess.CompletedProcess(command, returncode, stdout=stdout, stderr="")

    monkeypatch.setattr(semgrep_runner.subprocess, "run", run)


def report_for(file, **changes):
    report = {"results": [], "errors": [], "paths": {"scanned": [str(file.resolve())]}}
    report.update(changes)
    return json.dumps(report)


@pytest.mark.parametrize("error, message", [
    (FileNotFoundError(2, "No such file or directory", "semgrep"), "not installed"),
    (PermissionError(13, "Permission denied", "semgrep"), "could not be started"),
    (subprocess.TimeoutExpired("semgrep", 60), "timed out"),
])
def test_semgrep_process_problems(tmp_path, monkeypatch, error, message):
    file = write_file(tmp_path, "safe.py", "x = 1\n")
    fake_semgrep(monkeypatch, error=error)

    with pytest.raises(RuntimeError, match=message):
        run_semgrep(str(file))


def test_semgrep_unexpected_exit_code(tmp_path, monkeypatch):
    file = write_file(tmp_path, "safe.py", "x = 1\n")
    fake_semgrep(monkeypatch, stdout=report_for(file), returncode=2)

    with pytest.raises(RuntimeError, match="Semgrep failed"):
        run_semgrep(str(file))


@pytest.mark.parametrize("output", [
    "",
    "not json",
    "[]",
    "{}",
    '{"results": null, "errors": [], "paths": {"scanned": []}}',
    '{"results": [], "errors": [], "paths": {}}',
])
def test_semgrep_unreadable_output(tmp_path, monkeypatch, output):
    file = write_file(tmp_path, "safe.py", "x = 1\n")
    fake_semgrep(monkeypatch, stdout=output)

    with pytest.raises(RuntimeError, match="unexpected output"):
        run_semgrep(str(file))


@pytest.mark.parametrize("changes", [
    {"errors": [{"type": "Timeout", "level": "warn"}]},
    {"skipped_rules": [{"rule_id": "sql-string-formatting"}]},
])
def test_semgrep_partial_scan_is_not_clean(tmp_path, monkeypatch, changes):
    file = write_file(tmp_path, "safe.py", "x = 1\n")
    fake_semgrep(monkeypatch, stdout=report_for(file, **changes))

    with pytest.raises(RuntimeError, match="Scan errors"):
        run_semgrep(str(file))
