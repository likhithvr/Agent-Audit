import re


SECRET_PATTERN = re.compile(
    r"""(?i)(\b[A-Za-z0-9_]*(?:password|passwd|pwd|api[_-]?key|access[_-]?token|secret|token|private[_-]?key)\b['"]?\s*[:=]\s*)(?:(['"])[^\r\n]*?\2|[^\s,;)\]}'"]+)"""
)

BEARER_PATTERN = re.compile(
    r"(?i)(\bBearer\s+)[A-Za-z0-9._~+/\-=]+"
)

PRIVATE_KEY_PATTERN = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)


def redact_secrets(text):
    #replaces recognizable passwords and secrets with placeholders

    if text is None:
        return None

    text = PRIVATE_KEY_PATTERN.sub(
        "[REDACTED PRIVATE KEY]", text
    )

    text = SECRET_PATTERN.sub(
        lambda match: match.group(1) + "[REDACTED]",
        text,
    )

    text = BEARER_PATTERN.sub(
        lambda match: match.group(1) + "[REDACTED]",
        text,
    )

    return text
