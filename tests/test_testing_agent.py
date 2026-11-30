import json
from pathlib import Path

import pytest

from agentaudit import testing_agent as agent
from agentaudit.findings import Finding, ReviewResult
from agentaudit.gemini_runner import ModelAnswer


@pytest.fixture
def project(tmp_path):
    (tmp_path / "SYNTHETIC").write_text("Made up for testing.\n")
    (tmp_path / "bank.py").write_text(
        "def withdraw(balance, amount):\n"
        "    if amount < 0:\n"
        "        raise ValueError('negative amount')\n"
        "    return balance - amount\n")
    (tmp_path / "test_bank.py").write_text(
        "from bank import withdraw\n\n"
        "def test_normal():\n"
        "    assert withdraw(10, 1) == 9\n")
    return tmp_path


def tools(project):
    return [ReviewResult(reviewer="testing", tool=name, status="completed", file=str(project))
            for name in ("pytest", "coverage")]


def model(asked, problem=False):
    def ask(instructions, request):
        asked.append((instructions, request))
        findings = [{
            "line": 2, "quote": "if amount < 0:", "category": "missing-test",
            "severity": "medium", "message": "No provided test checks a negative withdrawal."
        }] if problem else []
        return ModelAnswer(json.dumps({"findings": findings, "notes": []}), "stand-in", 100, 10)
    return ask


def test_testing_ai_reads_tests_and_checks_its_source_quote(project, monkeypatch):
    runs, asked = [], []

    def scan(root):
        runs.append(root)
        return tools(root)

    monkeypatch.setattr(agent, "review_test_tools", scan)
    results = agent.testing_agent(project, ["bank.py"], trusted_tests=True, ask=model(asked, True))

    assert runs == [str(project)]
    assert [result.tool for result in results] == ["pytest", "coverage", "llm"]
    assert all(result.status == "completed" for result in results)
    assert "test_bank.py" in asked[0][1] and "assert withdraw(10, 1) == 9" in asked[0][1]
    assert "context" in asked[0][0].lower()
    finding, = results[-1].findings
    assert (finding.reviewer, finding.category, finding.line) == ("testing", "missing-test", 2)
    assert finding.file == str(project / "bank.py")
    assert finding.evidence == "if amount < 0:"


def test_tests_run_once_and_ai_runs_per_distinct_source(project, monkeypatch):
    (project / "fees.py").write_text("def fee(amount):\n    return amount\n")
    runs, asked = [], []
    monkeypatch.setattr(agent, "review_test_tools", lambda root: runs.append(root) or tools(root))

    results = agent.testing_agent(
        project, ["bank.py", "fees.py", "bank.py"], trusted_tests=True, ask=model(asked))

    assert len(runs) == 1 and len(asked) == 2
    assert [result.tool for result in results] == ["pytest", "coverage", "llm", "llm"]


def test_trust_is_required_before_execution_or_model_calls(project, monkeypatch):
    def refuse(*args):
        pytest.fail("must not run")

    monkeypatch.setattr(agent, "review_test_tools", refuse)
    results = agent.testing_agent(project, ["bank.py"], ask=refuse)
    assert len(results) == 2
    assert all(result.status == "failed" and "trusted" in result.error for result in results)


def test_test_tool_crash_remains_visible_alongside_ai_result(project, monkeypatch):
    def crash(root):
        raise RuntimeError("pytest did not start")

    monkeypatch.setattr(agent, "review_test_tools", crash)
    asked = []
    results = agent.testing_agent(project, ["bank.py"], trusted_tests=True, ask=model(asked))
    assert [result.status for result in results] == ["failed", "failed", "completed"]
    assert "pytest did not start" in asked[0][1]
    assert "failed" in asked[0][1]


def test_ai_failure_preserves_test_results(project, monkeypatch):
    monkeypatch.setattr(agent, "review_test_tools", tools)

    def unavailable(*args):
        raise RuntimeError("model unavailable")

    results = agent.testing_agent(project, ["bank.py"], trusted_tests=True, ask=unavailable)
    assert [result.status for result in results] == ["completed", "completed", "failed"]


def test_coverage_filenames_are_normalized_for_other_reviewers(project, monkeypatch):
    gap = Finding(reviewer="testing", tool="coverage", rule_id="COVERAGE_GAP",
                  severity="medium", message="A branch was not exercised.", file="bank.py", line=2)
    original = tools(project)
    original[1] = original[1].model_copy(update={"findings": (gap,)})
    monkeypatch.setattr(agent, "review_test_tools", lambda root: original)
    results = agent.testing_agent(project, ["bank.py"], trusted_tests=True, ask=model([]))
    assert results[1].findings[0].file == str(project / "bank.py")
    assert original[1].findings[0].file == "bank.py"


def test_context_without_marker_is_not_sent(project, monkeypatch):
    private = project / "tests"
    private.mkdir()
    (private / "test_extra.py").write_text("def test_extra():\n    assert True\n")
    monkeypatch.setattr(agent, "review_test_tools", tools)
    asked = []
    results = agent.testing_agent(project, ["bank.py"], trusted_tests=True, ask=model(asked))
    assert results[-1].status == "failed" and "SYNTHETIC" in results[-1].error
    assert asked == []


def test_context_secrets_are_hidden_in_requests_and_results(project, monkeypatch):
    secret = "FAKE-context-password"
    (project / "test_bank.py").write_text(f'password = "{secret}"\n')
    gap = Finding(reviewer="testing", tool="pytest", rule_id="TEST_FAILURE", severity="high",
                  message="Tests failed", file=str(project), evidence=f'assert actual == "{secret}"',
                  raw={"stdout": secret})
    original = tools(project)
    original[0] = original[0].model_copy(update={"findings": (gap,)})
    monkeypatch.setattr(agent, "review_test_tools", lambda root: original)
    asked = []
    results = agent.testing_agent(project, ["bank.py"], trusted_tests=True, ask=model(asked))
    assert results[-1].status == "completed"
    assert secret not in asked[0][1]
    assert all(secret not in result.model_dump_json() for result in results)


@pytest.mark.parametrize("files", [[], ["missing.py"], ["../outside.py"], ["SYNTHETIC"]])
def test_invalid_sources_are_rejected_before_tests_run(project, monkeypatch, files):
    monkeypatch.setattr(agent, "review_test_tools", lambda root: pytest.fail("must not run"))
    with pytest.raises(ValueError):
        agent.testing_agent(project, files, trusted_tests=True, ask=model([]))


def test_context_ignores_environment_and_build_folders(project, monkeypatch):
    for name in (".venv", "build", "node_modules"):
        folder = project / name
        folder.mkdir()
        (folder / "test_noise.py").write_text("this is not Python")
    monkeypatch.setattr(agent, "review_test_tools", tools)
    results = agent.testing_agent(project, ["bank.py"], trusted_tests=True, ask=model([]))
    assert results[-1].status == "completed"


def test_context_cannot_follow_symlinks_outside_project(project, tmp_path, monkeypatch):
    outside = project.parent / f"{project.name}-outside.py"
    outside.write_text("private = 'do not send'\n")
    (project / "test_outside.py").symlink_to(outside)
    monkeypatch.setattr(agent, "review_test_tools", tools)
    asked = []
    results = agent.testing_agent(project, ["bank.py"], trusted_tests=True, ask=model(asked))
    assert results[-1].status == "failed"
    assert asked == []


def test_tool_findings_for_other_sources_are_not_sent_to_each_file(project, monkeypatch):
    (project / "fees.py").write_text("def fee(amount):\n    return amount\n")
    gap = Finding(reviewer="testing", tool="coverage", rule_id="COVERAGE_GAP", severity="medium",
                  message="Only fees have this gap", file="fees.py", line=1)
    original = tools(project)
    original[1] = original[1].model_copy(update={"findings": (gap,)})
    monkeypatch.setattr(agent, "review_test_tools", lambda root: original)
    asked = []
    results = agent.testing_agent(
        project, ["bank.py", "fees.py"], trusted_tests=True, ask=model(asked))
    assert "Only fees have this gap" not in asked[0][1]
    assert "Only fees have this gap" in asked[1][1]
    assert results[1].findings[0].message == gap.message


def test_notes_for_each_source_are_kept_without_duplicating_tool_findings(project, monkeypatch):
    (project / "fees.py").write_text("def fee(amount):\n    return amount\n")
    gaps = tuple(Finding(reviewer="testing", tool="coverage", rule_id="COVERAGE_GAP",
                         severity="medium", message="A branch was not exercised.", file=name, line=1)
                 for name in ("bank.py", "fees.py"))
    original = tools(project)
    original[1] = original[1].model_copy(update={"findings": gaps})
    monkeypatch.setattr(agent, "review_test_tools", lambda root: original)

    def ask(instructions, request):
        name = "bank.py" if "File: bank.py\n" in request else "fees.py"
        text = {"findings": [], "notes": [{"finding": "T1", "note": f"Check {name}"}]}
        return ModelAnswer(json.dumps(text), "stand-in", 10, 5)

    results = agent.testing_agent(project, ["bank.py", "fees.py"], trusted_tests=True, ask=ask)
    assert len(results[1].findings) == 2
    assert [finding.ai_note for finding in results[1].findings] == ["Check bank.py", "Check fees.py"]
    assert all(finding.ai_note is None for finding in original[1].findings)


def test_tools_only_does_not_require_synthetic_context_or_a_model(project, monkeypatch):
    (project / "SYNTHETIC").unlink()
    monkeypatch.setattr(agent, "review_test_tools", tools)

    def refuse(*args):
        pytest.fail("tools-only mode must never call the model")

    results = agent.testing_agent(project, ["bank.py"], trusted_tests=True, use_ai=False, ask=refuse)
    assert [item.tool for item in results] == ["pytest", "coverage"]
    assert all(item.status == "completed" for item in results)
