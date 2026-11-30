import pytest

from agentaudit import test_reviewer
from agentaudit.redaction import redact_secrets

FAKE = "demo-connection-value-739"


@pytest.mark.parametrize("address", [
    f"postgres://demo:{FAKE}@localhost/payments",
    f"postgresql+psycopg://demo:{FAKE}@db.example/payments",
    f"https://demo:{FAKE}@example.test/status",
    f"redis://:{FAKE}@cache.example/0",
    f"mysql://demo:{FAKE}%40encoded@db.example/accounts",
])
def test_standalone_text_redaction_masks_url_passwords(address):
    text = f'Cannot connect: "{address}"\nRetry later.'

    result = redact_secrets(text)

    assert FAKE not in result
    assert "[REDACTED]@" in result
    assert result.count("\n") == text.count("\n")
    assert redact_secrets(result) == result


@pytest.mark.parametrize("text", [
    None, "", "https://example.test/status", "https://demo@example.test/status",
    "https://example.test:443/status?email=demo@example.test",
    "postgres://demo:[hidden]@db.example/accounts",
])
def test_urls_without_visible_passwords_are_unchanged(text):
    assert redact_secrets(text) == text


def test_direct_test_review_masks_urls_in_real_failed_test_and_coverage_evidence(tmp_path):
    # This fixture is our trusted generated code, not a security benchmark case.
    address = f"postgres://demo:{FAKE}@db.example/payments"
    (tmp_path / "app.py").write_text(
        f"def endpoint():\n    return {address!r}\n\n"
        f"def unused_endpoint():\n    return {address!r}\n", encoding="utf-8")
    (tmp_path / "test_app.py").write_text(
        "from app import endpoint\n\n"
        "def test_endpoint():\n    assert endpoint() == 'expected'\n", encoding="utf-8")

    pytest_result, coverage_result = test_reviewer.review_tests(tmp_path)

    assert pytest_result.status == coverage_result.status == "completed"
    assert pytest_result.findings[0].rule_id == "TEST_FAILURE"
    assert coverage_result.findings
    for result in (pytest_result, coverage_result):
        serialized = result.model_dump_json()
        assert FAKE not in serialized
        assert "[REDACTED]@db.example/payments" in serialized


def test_direct_test_review_masks_urls_when_the_runner_raises(tmp_path, monkeypatch):
    def unavailable(project):
        raise RuntimeError(f"Cannot connect to postgres://demo:{FAKE}@db.example/payments")

    monkeypatch.setattr(test_reviewer, "run_tests", unavailable)

    results = test_reviewer.review_tests(tmp_path)

    assert len(results) == 2
    assert all(result.status == "failed" for result in results)
    assert all(FAKE not in result.model_dump_json() for result in results)
    assert all("[REDACTED]@db.example/payments" in result.error for result in results)
