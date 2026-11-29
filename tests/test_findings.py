from agentaudit.findings import Finding, ReviewResult
import pytest


def make_finding(**changes):
    # a valid finding that each test can change
    values = dict(
        reviewer="security",
        tool="semgrep",
        rule_id="sql-string-formatting",
        severity="high",
        message="SQL is built with string formatting",
        file="app/payments.py",
        line=12,
    )
    values.update(changes)
    return Finding(**values)


def test_finding_defaults_to_a_tool_source():
    finding = make_finding()

    assert finding.source == "tool"
    assert finding.category is None
    assert finding.ai_note is None


def test_finding_can_be_about_a_whole_file():
    finding = make_finding(reviewer="testing", tool="coverage", line=None)

    assert finding.line is None


def test_result_survives_a_round_trip_through_json():
    finding = make_finding(category="sql-injection", source="ai", raw={"check_id": "x"})
    result = ReviewResult(reviewer="security", tool="semgrep", status="completed",
                          file="app/payments.py", findings=[finding], elapsed_seconds=1.5)

    assert ReviewResult.model_validate_json(result.model_dump_json()) == result


@pytest.mark.parametrize("changes", [
    {"severity": "urgent"},
    {"reviewer": "style"},
    {"source": "guess"},
    {"line": 0},
    {"line": 5, "end_line": 4},
    {"rule_id": ""},
    {"message": "   "},
    {"evidance": "a misspelled field name"},
])
def test_invalid_findings_are_rejected(changes):
    with pytest.raises(ValueError):
        make_finding(**changes)


@pytest.mark.parametrize("values", [
    # a failure has to say what went wrong
    {"status": "failed"},
    {"status": "failed", "error": "  "},
    # a completed review cannot also report a failure
    {"status": "completed", "error": "timed out"},
    {"status": "partly"},
])
def test_a_failure_cannot_look_like_a_clean_review(values):
    with pytest.raises(ValueError):
        ReviewResult(reviewer="security", tool="bandit", **values)


def test_result_rejects_findings_from_another_reviewer():
    with pytest.raises(ValueError, match="same reviewer and tool"):
        ReviewResult(reviewer="performance", tool="semgrep", status="completed", findings=[make_finding()])


def test_result_rejects_findings_from_another_tool():
    with pytest.raises(ValueError):
        ReviewResult(reviewer="security", tool="bandit", status="completed", findings=[make_finding()])


def test_a_failed_result_cannot_be_turned_into_a_clean_one():
    result = ReviewResult(reviewer="security", tool="bandit", status="failed", error="timed out")

    with pytest.raises(ValueError):
        result.status = "completed"

    #the rejected change must leave nothing behind
    assert result.status == "failed"
    assert result.error == "timed out"


def test_a_finding_cannot_be_changed_after_it_is_created():
    finding = make_finding()

    with pytest.raises(ValueError):
        finding.end_line = 1

    assert finding.end_line is None


def test_findings_cannot_be_added_after_the_result_is_created():
    result = ReviewResult(reviewer="security", tool="semgrep", status="completed",
                          findings=[make_finding()])

    with pytest.raises(AttributeError):
        result.findings.append(make_finding())

    assert len(result.findings) == 1
