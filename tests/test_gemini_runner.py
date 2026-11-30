import io
import json
import urllib.error

import pytest

from agentaudit import gemini_runner
from agentaudit.gemini_runner import DEFAULT_MODEL, ask_gemini

KEY = "made-up-key-123456"
ANSWER = {
    "candidates": [{"content": {"parts": [
        {"text": "thinking", "thought": True}, {"text": '{"findings": '}, {"text": "[]}"}]}}],
    "usageMetadata": {"promptTokenCount": 11, "candidatesTokenCount": 7},
}


@pytest.fixture(autouse=True)
def no_real_settings(tmp_path, monkeypatch):
    monkeypatch.setattr(gemini_runner, "KEY_FILE", tmp_path / ".env")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_MODEL", raising=False)


def service(monkeypatch, *replies):
    """replaces the network. each reply is a dictionary or an error to raise"""
    remaining, sent = list(replies), []

    def urlopen(request, timeout, context):
        sent.append((request, timeout, context))
        reply = remaining.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return io.BytesIO(json.dumps(reply).encode())

    monkeypatch.setattr(gemini_runner.urllib.request, "urlopen", urlopen)
    return sent


def http_error(code, details="quota"):
    return urllib.error.HTTPError("address", code, "problem", {}, io.BytesIO(details.encode()))


def test_the_question_is_sent_with_the_key_in_a_header(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", KEY)
    sent = service(monkeypatch, ANSWER)

    answer = ask_gemini("the role", "the code")

    request, timeout, context = sent[0]
    assert (answer.text, answer.model) == ('{"findings": []}', DEFAULT_MODEL)
    assert (answer.input_tokens, answer.output_tokens) == (11, 7)
    assert request.full_url.startswith("https://generativelanguage.googleapis.com/")
    assert DEFAULT_MODEL in request.full_url and KEY not in request.full_url
    assert request.get_header("X-goog-api-key") == KEY
    body = json.loads(request.data)
    assert body["systemInstruction"]["parts"][0]["text"] == "the role"
    assert body["contents"][0]["parts"][0]["text"] == "the code"
    assert body["generationConfig"] == {"temperature": 0, "responseMimeType": "application/json"}
    assert timeout == 60
    #certificates must still be checked
    assert context.check_hostname and context.verify_mode.name == "CERT_REQUIRED"


def test_the_key_and_model_can_come_from_the_env_file(monkeypatch):
    gemini_runner.KEY_FILE.write_text(
        f'# local settings\nGEMINI_API_KEY="{KEY}"\nGEMINI_MODEL = other-model\n', encoding="utf-8")
    sent = service(monkeypatch, ANSWER)

    assert ask_gemini("role", "code").model == "other-model"
    assert sent[0][0].get_header("X-goog-api-key") == KEY


def test_a_missing_key_is_explained_without_calling_the_service(monkeypatch):
    sent = service(monkeypatch)

    with pytest.raises(RuntimeError, match="GEMINI_API_KEY is not set"):
        ask_gemini("role", "code")

    assert sent == []


@pytest.mark.parametrize("code", [429, 503])
def test_a_busy_service_is_tried_once_more(monkeypatch, code):
    monkeypatch.setenv("GEMINI_API_KEY", KEY)
    waits = []
    monkeypatch.setattr(gemini_runner.time, "sleep", waits.append)
    sent = service(monkeypatch, http_error(code), ANSWER)

    assert ask_gemini("role", "code").input_tokens == 11
    assert len(sent) == 2 and waits == [gemini_runner.WAIT_SECONDS]


@pytest.mark.parametrize("replies, attempts", [
    ([http_error(429), http_error(429)], 2),
    ([http_error(403, f"bad key {KEY}")], 1),
])
def test_a_refused_request_raises_without_showing_the_key(monkeypatch, replies, attempts):
    monkeypatch.setenv("GEMINI_API_KEY", KEY)
    monkeypatch.setattr(gemini_runner.time, "sleep", lambda seconds: None)
    sent = service(monkeypatch, *replies)

    with pytest.raises(RuntimeError, match="code (429|403)") as stopped:
        ask_gemini("role", "code")

    assert KEY not in str(stopped.value)
    assert len(sent) == attempts


@pytest.mark.parametrize("reply", [
    urllib.error.URLError("no network"), TimeoutError("timed out"), {}, {"candidates": []},
    {"candidates": [{"content": {"parts": [{"text": "  "}]}}]},
])
def test_no_answer_is_an_error(monkeypatch, reply):
    monkeypatch.setenv("GEMINI_API_KEY", KEY)
    service(monkeypatch, reply)

    with pytest.raises(RuntimeError, match="Gemini"):
        ask_gemini("role", "code")


def test_an_explicit_output_limit_is_sent_to_the_service(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", KEY)
    sent = service(monkeypatch, ANSWER)

    ask_gemini("role", "code", max_output_tokens=1024)

    assert json.loads(sent[0][0].data)["generationConfig"]["maxOutputTokens"] == 1024


@pytest.mark.parametrize("limit", [True, 0, -1, 1.5, "1024"])
def test_an_invalid_output_limit_never_calls_the_service(monkeypatch, limit):
    sent = service(monkeypatch)

    with pytest.raises(ValueError, match="positive integer"):
        ask_gemini("role", "code", max_output_tokens=limit)

    assert sent == []
