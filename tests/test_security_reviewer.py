from agentaudit import security_reviewer
from agentaudit.security_reviewer import review_security
import pytest

# temporary code with a shell command (line 4) and unsafe SQL (line 5)
UNSAFE_CODE = (
    "import subprocess\n"
    "\n"
    "def export(cursor, account_id):\n"
    '    subprocess.run("export " + account_id, shell=True)\n'
    '    cursor.execute(f"SELECT * FROM accounts WHERE id = {account_id}")\n'
)


def review_code(tmp_path, code):
    file = tmp_path / "payments.py"
    file.write_text(code, encoding="utf-8")
    bandit, semgrep = review_security(str(file))
    return file, bandit, semgrep


@pytest.mark.parametrize("rule, category", [("B324", "weak-cryptography"), ("B306", "insecure-tempfile")])
def test_existing_bandit_checks_get_stable_shared_categories(tmp_path, rule, category):
    file = tmp_path / "sample.py"
    file.write_text("value = 1\n")
    raw = {"test_id": rule, "line_range": [1], "issue_severity": "MEDIUM", "issue_text": "Existing Bandit warning"}
    finding = security_reviewer.bandit_finding(raw, str(file))
    assert finding.category == category
    assert finding.rule_id == rule and finding.raw == raw


def test_security_review_runs_both_scanners(tmp_path):
    file, bandit, semgrep = review_code(tmp_path, UNSAFE_CODE)

    assert [bandit.tool, semgrep.tool] == ["bandit", "semgrep"]
    for result in (bandit, semgrep):
        assert result.reviewer == "security"
        assert result.status == "completed"
        assert result.file == str(file)
        assert result.elapsed_seconds > 0


def test_both_tools_describe_the_same_problem_the_same_way(tmp_path):
    _, bandit, semgrep = review_code(tmp_path, UNSAFE_CODE)

    for result in (bandit, semgrep):
        found = {(finding.line, finding.category) for finding in result.findings}
        assert (4, "command-injection") in found
        assert (5, "sql-injection") in found


def test_findings_keep_the_original_tool_details(tmp_path):
    _, bandit, semgrep = review_code(tmp_path, UNSAFE_CODE)

    shell = next(f for f in bandit.findings if f.rule_id == "B602")
    assert (shell.severity, shell.raw_severity) == ("high", "HIGH")
    assert shell.raw["test_id"] == "B602"
    assert "shell=True" in shell.evidence

    sql = next(f for f in semgrep.findings if f.rule_id == "sql-string-formatting")
    assert (sql.severity, sql.raw_severity) == ("high", "ERROR")
    assert sql.raw["check_id"] == "sql-string-formatting"
    #semgrep does not return the code, so it is read from the file
    assert sql.evidence == 'cursor.execute(f"SELECT * FROM accounts WHERE id = {account_id}")'
    assert sql.source == "tool"


def test_evidence_matches_the_line_when_a_file_has_form_feeds(tmp_path):
    #a form feed is not a line break for either scanner
    code = "import os\n\x0c\ndef run(value):\n    eval(value)\n    os.system(value)\n"
    _, bandit, semgrep = review_code(tmp_path, code)

    for result in (bandit, semgrep):
        evidence = {f.line: f.evidence for f in result.findings if f.category}
        assert evidence == {4: "eval(value)", 5: "os.system(value)"}


def test_a_call_on_several_lines_is_reported_the_same_by_both_tools(tmp_path):
    code = "import subprocess\nsubprocess.call(\n    command,\n    shell=True)\n"
    _, bandit, semgrep = review_code(tmp_path, code)

    for result in (bandit, semgrep):
        finding = next(f for f in result.findings if f.category == "command-injection")
        assert (finding.line, finding.end_line) == (2, 4)
        assert finding.evidence == "subprocess.call(\n    command,\n    shell=True)"


def test_informational_bandit_notes_have_no_category(tmp_path):
    _, bandit, _ = review_code(tmp_path, UNSAFE_CODE)

    #B404 only says that subprocess was imported
    note = next(f for f in bandit.findings if f.rule_id == "B404")
    assert note.category is None


def test_clean_code_completes_with_no_findings(tmp_path):
    _, bandit, semgrep = review_code(tmp_path, "def add(a, b):\n    return a + b\n")

    for result in (bandit, semgrep):
        assert result.status == "completed"
        assert result.findings == ()


def test_one_scanner_failing_keeps_the_other_result(tmp_path, monkeypatch):
    def broken_bandit(target):
        raise RuntimeError("Bandit scan timed out")

    monkeypatch.setattr(security_reviewer, "run_bandit", broken_bandit)

    _, bandit, semgrep = review_code(tmp_path, UNSAFE_CODE)

    assert bandit.status == "failed"
    assert "timed out" in bandit.error
    assert semgrep.status == "completed"
    assert semgrep.findings


@pytest.mark.parametrize("raw", [{}, {"check_id": "x"}])
def test_unexpected_tool_output_is_a_failure(tmp_path, monkeypatch, raw):
    monkeypatch.setattr(security_reviewer, "run_semgrep", lambda target: [raw])

    _, _, semgrep = review_code(tmp_path, UNSAFE_CODE)

    assert semgrep.status == "failed"
    assert semgrep.findings == ()


def test_missing_file_is_not_a_clean_review(tmp_path):
    results = review_security(str(tmp_path / "nonexistent.py"))

    assert [result.status for result in results] == ["failed", "failed"]
    assert all("does not exist" in result.error for result in results)
