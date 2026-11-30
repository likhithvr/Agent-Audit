#asks google's gemini service one question and returns its answer
import http.client
import json
import os
import ssl
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import NamedTuple

import certifi

DEFAULT_MODEL = "gemini-3.5-flash-lite"
ADDRESS = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
# local settings kept out of git
KEY_FILE = Path(__file__).resolve().parents[2] / ".env"
# the service is busy or the free limit was hit, so one more try is worthwhile
RETRY_CODES = {429, 500, 502, 503}
WAIT_SECONDS = 30


class ModelAnswer(NamedTuple):
    text: str
    model: str
    input_tokens: int | None
    output_tokens: int | None


def setting(name):
    #the environment comes first, then the .env file. the key is never put into
    #the environment, so programs started later do not receive it
    if os.environ.get(name):
        return os.environ[name]

    if KEY_FILE.is_file():
        for line in KEY_FILE.read_text(encoding="utf-8").splitlines():
            key, found, value = line.partition("=")
            if found and key.strip() == name:
                return value.strip().strip("'\"")

    return None


def send(request, key):
    #certificates are checked against certifi's list on every computer
    context = ssl.create_default_context(cafile=certifi.where())

    for attempt in (1, 2):
        try:
            with urllib.request.urlopen(request, timeout=60, context=context) as response:
                return json.load(response)
        except urllib.error.HTTPError as error:
            if error.code in RETRY_CODES and attempt == 1:
                time.sleep(WAIT_SECONDS)
                continue
            details = error.read().decode("utf-8", "replace").replace(key, "[hidden]")[:300]
            raise RuntimeError(f"Gemini request failed with code {error.code}: {details}") from None
        except (OSError, ValueError, http.client.HTTPException) as error:
            raise RuntimeError(f"Gemini request failed: {error}") from None


def ask_gemini(instructions, request, *, max_output_tokens=None):
    if max_output_tokens is not None and (
            type(max_output_tokens) is not int or max_output_tokens < 1):
        raise ValueError("max_output_tokens must be a positive integer")
    key = setting("GEMINI_API_KEY")
    if not key:
        raise RuntimeError("GEMINI_API_KEY is not set. Add it to the .env file")

    model = setting("GEMINI_MODEL") or DEFAULT_MODEL
    body = {
        "systemInstruction": {"parts": [{"text": instructions}]},
        "contents": [{"role": "user", "parts": [{"text": request}]}],
        "generationConfig": {"temperature": 0, "responseMimeType": "application/json"},
    }
    if max_output_tokens is not None:
        body["generationConfig"]["maxOutputTokens"] = max_output_tokens
    #the key goes in a header, so it never appears in the address
    report = send(urllib.request.Request(
        ADDRESS.format(model=model), data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "x-goog-api-key": key}), key)

    try:
        parts = report["candidates"][0]["content"]["parts"]
        #some models also return their reasoning, which is not part of the answer
        text = "".join(part.get("text", "") for part in parts if not part.get("thought"))
        usage = report.get("usageMetadata", {})
    except (KeyError, IndexError, TypeError, AttributeError):
        raise RuntimeError(f"Gemini returned no answer: {str(report)[:300]}") from None

    if not text.strip():
        raise RuntimeError("Gemini returned an empty answer")

    return ModelAnswer(text, model, usage.get("promptTokenCount"), usage.get("candidatesTokenCount"))
