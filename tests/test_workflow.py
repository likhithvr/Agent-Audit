from pathlib import Path
import sys
from types import ModuleType

import pytest

from agentaudit.findings import ReviewResult
from agentaudit.workflow import REVIEWERS, run_review


def handlers(calls, broken=None):
    def handler(reviewer):
        def run(target):
            calls.append((reviewer, Path(target).name))
            if reviewer == broken:
                raise RuntimeError('password="fake-secret-value"')
            return [ReviewResult(reviewer=reviewer, tool="example", status="completed")]
        return run
    return {name: handler(name) for name in REVIEWERS}


def test_all_reviewers_finish_before_aggregation(tmp_path):
    source = tmp_path / "bank.py"
    source.write_text("balance = 1\n")
    calls = []

    def aggregate(results):
        assert {r.reviewer for r in results} == set(REVIEWERS)
        calls.append(("aggregate", ""))
        return {"count": len(results)}

    result = run_review(tmp_path, [source], handlers=handlers(calls), aggregate=aggregate)
    assert calls == [(name, "bank.py" if name != "testing" else tmp_path.name)
                     for name in REVIEWERS] + [("aggregate", "")]
    assert result["report"] == {"count": 4}


def test_crashed_reviewer_keeps_other_results_and_hides_secret(tmp_path):
    source = tmp_path / "bank.py"
    source.write_text("balance = 1\n")
    result = run_review(tmp_path, [source], handlers=handlers([], "security"))
    assert len(result["results"]) == 4
    failed = result["results"][0]
    assert failed.status == "failed"
    assert "fake-secret-value" not in failed.error
    assert all(r.status == "completed" for r in result["results"][1:])


def test_testing_runs_once_for_a_project_and_paths_are_deduplicated(tmp_path):
    first, second = tmp_path / "a.py", tmp_path / "b.py"
    first.write_text("x = 1\n")
    second.write_text("x = 2\n")
    calls = []
    result = run_review(tmp_path, [first, second, first], handlers=handlers(calls))
    assert len(result["results"]) == 7
    assert sum(name == "testing" for name, _ in calls) == 1


@pytest.mark.parametrize("bad", [[], ["missing.py"], ["../outside.py"]])
def test_invalid_inputs_are_rejected_before_reviewing(tmp_path, bad):
    calls = []
    with pytest.raises(ValueError):
        run_review(tmp_path, bad, handlers=handlers(calls))
    assert calls == []


def test_wrong_reviewer_result_is_a_failure(tmp_path):
    source = tmp_path / "bank.py"
    source.write_text("x = 1\n")
    runs = handlers([])
    runs["security"] = lambda target: [ReviewResult(
        reviewer="testing", tool="example", status="completed")]
    result = run_review(tmp_path, [source], handlers=runs)
    assert result["results"][0].status == "failed"


def test_empty_result_cannot_look_completed(tmp_path):
    source = tmp_path / "bank.py"
    source.write_text("x = 1\n")
    runs = handlers([])
    runs["security"] = lambda target: []
    assert run_review(tmp_path, [source], handlers=runs)["results"][0].status == "failed"


def test_testing_requires_explicit_trust_by_default(tmp_path, monkeypatch):
    from agentaudit import workflow

    source = tmp_path / "bank.py"
    source.write_text("x = 1\n")
    monkeypatch.setattr(workflow, "security_agent", lambda *a, **kw: [])
    monkeypatch.setattr(workflow, "maintainability_agent", lambda *a, **kw: [])
    monkeypatch.setattr(workflow, "performance_agent", lambda *a, **kw: [])
    result = run_review(tmp_path, [source])
    testing = [r for r in result["results"] if r.reviewer == "testing"]
    assert len(testing) == 2
    assert all(r.status == "failed" and "trusted" in r.error for r in testing)


def test_trusted_testing_receives_project_once(tmp_path, monkeypatch):
    from agentaudit import workflow
    from agentaudit.gemini_runner import ModelAnswer

    first, second = tmp_path / "a.py", tmp_path / "b.py"
    first.write_text("x = 1\n")
    second.write_text("x = 2\n")
    (tmp_path / "SYNTHETIC").write_text("Made up for testing.\n")
    called = []
    module = ModuleType("agentaudit.test_reviewer")

    def review_tests(project):
        called.append(project)
        return [ReviewResult(reviewer="testing", tool=tool, status="completed")
                for tool in ("pytest", "coverage")]

    module.review_tests = review_tests
    monkeypatch.setitem(sys.modules, "agentaudit.test_reviewer", module)
    for reviewer in ("security", "maintainability", "performance"):
        monkeypatch.setattr(workflow, f"{reviewer}_agent", lambda *a, **kw: [])

    asked = []

    def ask(*args):
        asked.append(args)
        return ModelAnswer('{"findings": [], "notes": []}', "stand-in", 10, 5)

    result = run_review(tmp_path, [first, second], trusted_tests=True, ask=ask)
    testing = [r for r in result["results"] if r.reviewer == "testing"]
    assert called == [str(tmp_path.resolve())]
    assert len(asked) == 2
    assert [(r.tool, r.status) for r in testing] == [
        ("pytest", "completed"), ("coverage", "completed"),
        ("llm", "completed"), ("llm", "completed")]


def test_aggregator_crash_keeps_all_reviewer_results(tmp_path):
    source = tmp_path / "bank.py"
    source.write_text("x = 1\n")

    def crash(results):
        raise RuntimeError('password="fake-aggregation-secret"')

    result = run_review(tmp_path, [source], handlers=handlers([]), aggregate=crash)
    assert len(result["results"]) == 4
    assert all(item.status == "completed" for item in result["results"])
    assert "fake-aggregation-secret" not in result["aggregation_error"]
    assert "RuntimeError" in result["aggregation_error"]


def test_tools_only_runs_static_reviewers_and_never_calls_ai(tmp_path, monkeypatch):
    from agentaudit import testing_agent, workflow

    source = tmp_path / "bank.py"
    source.write_text("x = 1\n")
    calls = []
    runs = handlers(calls)
    for reviewer in ("security", "maintainability", "performance"):
        monkeypatch.setattr(workflow, f"review_{reviewer}",
                            lambda target, _run=runs[reviewer], **kw: _run(target))
    monkeypatch.setattr(testing_agent, "review_test_tools", runs["testing"])

    def refuse(*args):
        pytest.fail("tools-only mode must never call the model")

    result = run_review(tmp_path, [source], trusted_tests=True, use_ai=False, ask=refuse)
    assert [name for name, _ in calls] == list(REVIEWERS)
    assert all(item.status == "completed" and item.tool != "llm" for item in result["results"])
