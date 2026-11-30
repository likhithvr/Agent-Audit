import json

from agentaudit import maintainability_reviewer
from agentaudit.gemini_runner import ModelAnswer
from agentaudit.maintainability_reviewer import maintainability_agent, review_maintainability

TOO_MANY_INPUTS = "def settle(a, b, c, d, e, f, g):\n    return a\n"


def write_file(folder, name, text):
    file = folder / name
    file.write_text(text, encoding="utf-8")
    return file


def test_review_reports_findings_in_the_shared_format(tmp_path):
    file = write_file(tmp_path, "payments.py", TOO_MANY_INPUTS)

    [result] = review_maintainability(str(file))
    [finding] = result.findings

    assert (result.reviewer, result.tool, result.status) == ("maintainability", "ruff", "completed")
    assert (finding.rule_id, finding.severity, finding.category) == ("PLR0913", "low", "too-many-inputs")
    assert (finding.file, finding.line, finding.end_line) == (str(file), 1, 1)
    assert finding.evidence == "def settle(a, b, c, d, e, f, g):"
    assert finding.raw["code"] == "PLR0913"


def test_a_complex_function_is_more_severe(tmp_path):
    code = (
        "def fee(amount):\n"
        + "".join(f"    if amount == {i}:\n        amount += 1\n" for i in range(11))
        + "    return amount\n"
    )
    file = write_file(tmp_path, "complex.py", code)

    [result] = review_maintainability(str(file))
    complex_finding = next(f for f in result.findings if f.rule_id == "C901")

    assert (complex_finding.severity, complex_finding.category) == ("medium", "high-complexity")


def test_clean_code_completes_with_no_findings(tmp_path):
    file = write_file(tmp_path, "safe.py", "def add(a, b):\n    return a + b\n")

    [result] = review_maintainability(str(file))

    assert (result.status, result.findings) == ("completed", ())


def test_a_broken_file_is_a_failed_review(tmp_path):
    file = write_file(tmp_path, "broken.py", "def broken(:\n    pass\n")

    [result] = review_maintainability(str(file))

    assert result.status == "failed"
    assert "not valid Python" in result.error


def test_a_tool_failure_is_a_failed_review(tmp_path, monkeypatch):
    def broken_ruff(target):
        raise RuntimeError("Ruff timed out")

    monkeypatch.setattr(maintainability_reviewer, "run_ruff", broken_ruff)
    file = write_file(tmp_path, "safe.py", "x = 1\n")

    [result] = review_maintainability(str(file))

    assert (result.status, result.findings) == ("failed", ())


def test_the_maintainability_agent_runs_ruff_and_then_the_ai_step(tmp_path):
    write_file(tmp_path, "SYNTHETIC", "made up\n")
    file = write_file(tmp_path, "payments.py", TOO_MANY_INPUTS)
    asked = []

    def ask(instructions, request):
        asked.append((instructions, request))
        note = {"finding": "T1", "note": "Group the inputs into one object."}
        return ModelAnswer(json.dumps({"findings": [], "notes": [note]}), "stand-in", 1, 1)

    results = maintainability_agent(str(file), ask=ask)

    assert [(r.reviewer, r.tool, r.status) for r in results] == [
        ("maintainability", "ruff", "completed"), ("maintainability", "llm", "completed")]
    assert results[0].findings[0].ai_note == "Group the inputs into one object."
    assert "maintainability reviewer" in asked[0][0]
