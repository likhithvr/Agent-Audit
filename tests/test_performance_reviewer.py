import json

from agentaudit import performance_reviewer
from agentaudit.gemini_runner import ModelAnswer
from agentaudit.performance_reviewer import performance_agent, review_performance

SLOW_CODE = (
    "def settle(cursor, connection, payments):\n"
    "    for payment in payments:\n"
    "        cursor.execute(QUERY, (payment,))\n"
    "        connection.commit()\n"
    "\n"
    "def large(payments):\n"
    "    result = []\n"
    "    for payment in payments:\n"
    "        if payment > 1000:\n"
    "            result.append(payment)\n"
    "    return result\n"
)


def review(tmp_path, code):
    file = tmp_path / "payments.py"
    file.write_text(code, encoding="utf-8")
    return file, review_performance(str(file))


def test_both_checks_report_in_the_shared_format(tmp_path):
    file, (ruff, loops) = review(tmp_path, SLOW_CODE)

    assert [ruff.tool, loops.tool] == ["ruff", "loop-check"]
    for result in (ruff, loops):
        assert (result.reviewer, result.status, result.file) == ("performance", "completed", str(file))

    slow, = ruff.findings
    assert (slow.rule_id, slow.category, slow.severity, slow.line) == ("PERF401", "slow-loop", "low", 10)
    assert slow.evidence == "result.append(payment)"

    query, commit = loops.findings
    assert (query.rule_id, query.category, query.severity) == ("database-call-in-loop", "repeated-query", "medium")
    assert (query.line, query.evidence) == (3, "cursor.execute(QUERY, (payment,))")
    assert "cursor.execute" in query.message and "line 2" in query.message
    assert (commit.rule_id, commit.category, commit.severity) == ("commit-in-loop", "locking", "low")
    #changing when data is saved changes what happens after a failure
    assert "fails" in commit.message


def test_network_calls_are_blocking_calls(tmp_path):
    _, (_, loops) = review(tmp_path, "for p in payments:\n    requests.post(URL, json=p)\n")

    finding, = loops.findings
    assert (finding.category, finding.severity) == ("blocking-call", "medium")


def test_clean_code_completes_with_no_findings(tmp_path):
    _, results = review(tmp_path, "def total(values):\n    return sum(values)\n")

    assert [(r.status, r.findings) for r in results] == [("completed", ()), ("completed", ())]


def test_a_broken_file_fails_both_checks(tmp_path):
    _, results = review(tmp_path, "def broken(:\n")

    assert [result.status for result in results] == ["failed", "failed"]


def test_one_failing_check_keeps_the_other(tmp_path, monkeypatch):
    def broken(target):
        raise RuntimeError("check crashed")

    monkeypatch.setattr(performance_reviewer, "run_loop_check", broken)

    _, (ruff, loops) = review(tmp_path, SLOW_CODE)

    assert ruff.status == "completed" and ruff.findings
    assert loops.status == "failed" and "check crashed" in loops.error


def test_the_performance_agent_runs_its_checks_and_then_the_ai_step(tmp_path):
    (tmp_path / "SYNTHETIC").write_text("made up\n", encoding="utf-8")
    file, _ = review(tmp_path, SLOW_CODE)
    asked = []

    def ask(instructions, request):
        asked.append((instructions, request))
        return ModelAnswer(json.dumps({"findings": [], "notes": []}), "stand-in", 1, 1)

    results = performance_agent(str(file), ask=ask)

    assert [result.tool for result in results] == ["ruff", "loop-check", "llm"]
    assert all(result.reviewer == "performance" and result.status == "completed" for result in results)
    assert "performance reviewer" in asked[0][0]
    assert "(loop-check, database-call-in-loop, line 3, medium)" in asked[0][1]
