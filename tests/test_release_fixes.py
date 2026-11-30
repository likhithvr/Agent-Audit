#regression tests for problems found in the final release check
import json
import time

import pytest

from agentaudit import cli
from agentaudit.ai_step import MAX_CHARACTERS, add_ai_review
from agentaudit.findings import Finding, ReviewResult
from agentaudit.gemini_runner import ModelAnswer
from agentaudit.redaction import redact_secrets
from agentaudit.review_aggregator import aggregate_reviews, export_report_json, format_report
from agentaudit.test_reviewer import review_tests
from agentaudit.testing_agent import testing_agent as run_testing_agent

SECRET = "Zq7-made-up-value"


def make_project(tmp_path, files):
    for name, code in files.items():
        (tmp_path / name).write_text(code, encoding="utf-8")
    return tmp_path


def stand_in(*answers, asked=None):
    """gives the answers in order and repeats the last one"""
    asked = [] if asked is None else asked

    def ask(instructions, request):
        asked.append(request)
        answer = answers[min(len(asked), len(answers)) - 1]
        return ModelAnswer(json.dumps(answer), "stand-in", 1, 1)

    return ask


# the shared text filter

@pytest.mark.parametrize("text", [
    'password = b"{}"',
    'password = f"{}"',
    "password = rb'{}'",
    'password = """{}"""',
    'password = """first\n{}\nlast"""',
    'password: str = "{}"',
    'if password == "{}":',
    "config['db_password'] = '{}'",
    "db_pass = '{}'",
    'password = "escaped \\" {}"',
    "# token={}",
    "TOKEN={}",
    "password: {}",
    "Authorization: Bearer {}",
    "token: Bearer {}",
    "-----BEGIN PRIVATE KEY-----\n{}",
])
def test_the_text_filter_hides_written_secrets(text):
    assert SECRET not in redact_secrets(text.format(SECRET))


@pytest.mark.parametrize("text", [
    "token = get_token(user)",
    "password=get_password()",
    "if token == expected:",
    'password = os.environ["APP_PASSWORD"]',
    "def connect(password: str) -> None:",
    "secret = request.headers",
    "input_tokens: 508",
    "token = None",
    "ask(request, max_output_tokens=max_output_tokens)",
    "run(output_token_limit=limit)",
    "total_tokens = 482913",
])
def test_the_text_filter_leaves_harmless_code_readable(text):
    assert redact_secrets(text) == text


@pytest.mark.parametrize("text", [
    "x-api-key: {}", "ACCESS-KEY={}", "auth_token={}", "my_password_2 = '{}'",
])
def test_the_text_filter_knows_names_with_prefixes_and_dashes(text):
    assert SECRET not in redact_secrets(text.format(SECRET))


@pytest.mark.parametrize("text", [
    "token" * 20000,
    "password" + " " * 40000 + "x",
    "password:" + " " * 40000 + "x",
    'password = "' + "\\" * 40000,
])
def test_unusual_output_does_not_stall_the_filter(text):
    start = time.perf_counter()

    redact_secrets(text)

    assert time.perf_counter() - start < 2


def test_filtering_twice_changes_nothing():
    once = redact_secrets(f'password = "{SECRET}"\nTOKEN={SECRET}\nAuthorization: Bearer {SECRET}')

    assert redact_secrets(once) == once


# saved results

def test_a_secret_on_an_untested_line_is_not_saved(tmp_path):
    make_project(tmp_path, {
        "app.py": f'def a():\n    return 1\n\ndef connect():\n    db_pass = "{SECRET}"\n    return db_pass\n',
        "test_app.py": "from app import a\n\ndef test_a():\n    assert a() == 1\n",
    })

    pytest_result, coverage_result = review_tests(tmp_path)

    assert coverage_result.findings
    assert "db_pass" in coverage_result.findings[0].evidence
    for result in (pytest_result, coverage_result):
        assert SECRET not in result.model_dump_json()


def test_hidden_coverage_evidence_is_still_shown_in_the_report(tmp_path):
    #only reading the code shows that this default value is a secret
    make_project(tmp_path, {
        "app.py": (
            "import os\n\ndef a():\n    return 1\n\ndef connect():\n"
            f'    return os.getenv("API_KEY", "{SECRET}")\n'),
        "test_app.py": "from app import a\n\ndef test_a():\n    assert a() == 1\n",
    })
    results = review_tests(tmp_path)
    report = aggregate_reviews(results, reviewed_target=str(tmp_path))

    #the reviewer results are saved too, not only the report built from them
    assert all(SECRET not in result.model_dump_json() for result in results)
    for output in (format_report(report), export_report_json(report)):
        assert "os.getenv" in output and "unverified" not in output
        assert SECRET not in output


@pytest.mark.parametrize("app, test", [
    ("x = 1\n", f'def test_x():\n    password = b"{SECRET}"\n    assert password == b"other"\n'),
    #the name is only recognized in the code, not in the output
    (f'def connect():\n    dbpass = "{SECRET}"\n    return dbpass\n',
     'from app import connect\n\ndef test_x():\n    assert connect() == "other"\n'),
])
def test_a_secret_repeated_by_a_failing_test_is_not_saved(tmp_path, app, test):
    make_project(tmp_path, {"app.py": app, "test_app.py": test})

    results = review_tests(tmp_path)

    assert results[0].findings[0].rule_id == "TEST_FAILURE"
    for result in results:
        assert SECRET not in result.model_dump_json()


def test_the_saved_file_hides_what_the_screen_hides():
    saved = cli.export_data({
        "evidence": f"# token={SECRET}", "ai_note": f"Authorization: Bearer {SECRET}"})

    assert SECRET not in json.dumps(saved)


# failing tests in the report

def test_the_report_shows_why_a_test_failed(tmp_path):
    make_project(tmp_path, {
        "app.py": "x = 1\n",
        "test_app.py": f'def test_x():\n    password = "{SECRET}"\n    assert 1 + 1 == 3\n',
    })
    report = aggregate_reviews(review_tests(tmp_path), reviewed_target=str(tmp_path))

    text = format_report(report)
    saved = export_report_json(report)

    for output in (text, saved):
        assert "assert (1 + 1) == 3" in output or "assert 1 + 1 == 3" in output
        assert SECRET not in output
    assert "Tool output" in text


def test_long_tool_output_is_shortened_in_the_report(tmp_path):
    lines = "\n".join(f"line {number}" for number in range(500))
    finding = Finding(
        reviewer="testing", tool="pytest", rule_id="TEST_FAILURE", severity="high",
        message="failed", file=str(tmp_path), evidence=lines)
    result = ReviewResult(reviewer="testing", tool="pytest", status="completed", findings=[finding])

    text = format_report(aggregate_reviews([result], reviewed_target=str(tmp_path)))

    assert "line 499" in text and "line 10\n" not in text


# the ai step

def test_long_test_output_does_not_stop_the_ai_testing_review(tmp_path):
    make_project(tmp_path, {
        "SYNTHETIC": "made up\n", "app.py": "x = 1\n",
        "test_app.py": "def test_x():\n    print('y' * 70000)\n    assert False\n",
    })
    asked = []

    results = run_testing_agent(
        tmp_path, ["app.py"], trusted_tests=True, ask=stand_in({"findings": []}, asked=asked))

    assert (results[-1].tool, results[-1].status) == ("llm", "completed")
    assert len(asked[0]) <= MAX_CHARACTERS
    #pytest puts its summary at the end, so the end must be sent
    assert "1 failed" in asked[0]


def test_a_value_hidden_because_of_a_related_file_can_still_be_quoted(tmp_path):
    make_project(tmp_path, {
        "SYNTHETIC": "made up\n", "app.py": 'def kind():\n    return "checking"\n',
        "other.py": 'password = "checking"\n',
    })
    quoted = {
        "line": 2, "quote": 'return "[hidden]"', "category": "other-security",
        "severity": "low", "message": "problem"}
    records = []

    results = add_ai_review(
        "security", tmp_path / "app.py", [], ask=stand_in({"findings": [quoted]}),
        log=records.append, related_files=[tmp_path / "other.py"])

    finding, = results[-1].findings
    assert finding.evidence == 'return "[hidden]"'
    assert records[0]["rejected"] == []


def test_testing_notes_from_several_files_are_all_kept(tmp_path):
    make_project(tmp_path, {
        "SYNTHETIC": "made up\n", "a.py": "x = 1\n", "b.py": "y = 2\n",
        "test_x.py": "def test_x():\n    assert False\n",
    })

    def note(text, doubted):
        return {"findings": [], "notes": [
            {"finding": "T1", "likely_false_alarm": doubted, "note": text}]}

    results = run_testing_agent(
        tmp_path, ["a.py", "b.py"], trusted_tests=True,
        ask=stand_in(note("First view.", True), note("Second view.", False)))

    failure = results[0].findings[0]
    assert failure.ai_note == "First view. Second view."
    assert failure.likely_false_positive


def test_every_security_tool_is_expected_in_the_report():
    assert "finance-check" in cli.TOOLS["security"]
