import ast

import pytest

from agentaudit.maintainability_reviewer import review_maintainability
from agentaudit.redaction import HIDDEN, hide_in_source, hide_text
from agentaudit.review_tool import review_with
from agentaudit.security_reviewer import review_security

SECRET = "made-up-Value-123"


def masked(tmp_path, code):
    file = tmp_path / "settings.py"
    file.write_text(code, encoding="utf-8")
    return hide_in_source(file)


@pytest.mark.parametrize("code", [
    'password = "{}"\n',
    'self.api_key = "{}"\n',
    'DB_PASS: str = "{}"\n',
    'dbpass = "{}"\n',
    'auth_token = "{}"\n',
    'private_key = b"{}"\n',
    'client_secret = "prefix-" + "{}"\n',
    'passwords = ["{}"]\n',
    'connect(user, password="{}")\n',
    'def connect(user, password="{}"):\n    pass\n',
    'def connect(*, secret="{}"):\n    pass\n',
    'config = {{"password": "{}"}}\n',
    'config["api_key"] = "{}"\n',
    'if password == "{}":\n    pass\n',
    'value = os.getenv("API_KEY", "{}")\n',
    'url = "postgres://admin:{}@db/payments"\n',
    'password = """{}\nsecond line"""\n',
    'café = 1; password = "{}"\n',
    'passwords = {{"admin": "{}"}}\n',
    'token = f"a{{connect(password=\'{}\')}}b"\n',
    'password = "{}"\r\n',
    'password = """{}\nsecond line"""; print(password)\n',
    'if password in ["other", "{}"]:\n    pass\n',
    'if token != "ab" + "{}":\n    pass\n',
])
def test_secrets_written_in_code_are_hidden(tmp_path, code):
    text, _ = masked(tmp_path, code.format(SECRET))

    assert SECRET not in text
    assert HIDDEN in text
    #findings point at line numbers, so hiding must not move any line
    assert text.count("\n") == code.format(SECRET).count("\n")
    #the AI reviewer still has to read it as code
    ast.parse(text)


@pytest.mark.parametrize("code", [
    'password = os.environ["APP_PASSWORD"]\n',
    'api_key = os.getenv("API_KEY")\n',
    'query = "SELECT balance FROM accounts WHERE id = ?"\n',
    'if mode == "password":\n    pass\n',
    'password = None\n',
])
def test_code_without_a_written_secret_is_unchanged(tmp_path, code):
    assert masked(tmp_path, code)[0] == code


def test_one_secret_inside_another_does_not_damage_the_code(tmp_path):
    code = f"token = f\"a{{connect(password='{SECRET}')}}b\"\nprint(token)\n"

    assert masked(tmp_path, code)[0] == 'token = "[hidden]"\nprint(token)\n'


def test_the_code_around_a_secret_is_kept(tmp_path):
    text, values = masked(tmp_path, f'def a():\n    password = "{SECRET}"  # old\n    return 1\n')

    assert text == 'def a():\n    password = "[hidden]"  # old\n    return 1\n'
    assert values == {SECRET}


@pytest.mark.parametrize("text", [
    f"Possible hardcoded password: '{SECRET}'",
    f'syntax error near password = "{SECRET}"',
    f"{{'api_key': '{SECRET}'}}",
    f"cannot reach mysql://root:{SECRET}@localhost/bank",
])
def test_secrets_are_hidden_in_messages(text):
    assert SECRET not in hide_text(text, set())


def test_known_values_are_hidden_anywhere():
    assert hide_text(f"found {SECRET} twice: {SECRET}", {SECRET}) == "found [hidden] twice: [hidden]"
    #a very short value is only replaced where it is quoted
    assert hide_text("a = 'ab' in table", {"ab"}) == "a = '[hidden]' in table"


@pytest.mark.parametrize("code", [
    f'password = "{SECRET}"\n',
    #bandit also reports names that are not in our own list
    f'def check(token):\n    if token == "{SECRET}":\n        return True\n',
    f'PASSWORD_HASH_SEED = "{SECRET}"\nimport subprocess\nsubprocess.run(PASSWORD_HASH_SEED, shell=True)\n',
])
def test_review_results_never_contain_the_secret(tmp_path, code):
    file = tmp_path / "settings.py"
    file.write_text(code, encoding="utf-8")

    results = review_security(str(file))

    assert all(result.status == "completed" for result in results)
    assert any(result.findings for result in results)
    for result in results:
        assert SECRET not in result.model_dump_json()


@pytest.mark.parametrize("value", [
    f'f"{SECRET}{{suffix}}"',
    f'"""first part\n{SECRET}\nlast part"""',
    f'"ab" + f"{{suffix}}{SECRET}"',
])
def test_secrets_in_unusual_strings_never_reach_the_results(tmp_path, value):
    #the shell call gives both tools something to report right beside the secret
    file = tmp_path / "settings.py"
    file.write_text(
        f"import subprocess\npassword = {value}; subprocess.run(input(), shell=True)\n",
        encoding="utf-8")

    results = review_security(str(file))

    assert all(result.status == "completed" and result.findings for result in results)
    for result in results:
        assert SECRET not in result.model_dump_json()


def test_evidence_is_read_from_the_hidden_code(tmp_path):
    #too short to be replaced wherever it appears, so only hiding the code covers it
    file = tmp_path / "settings.py"
    file.write_text(
        'import subprocess\npassword = f"Q7{x}"; subprocess.run(input(), shell=True)\n',
        encoding="utf-8")

    for result in review_security(str(file)):
        evidence = [finding.evidence for finding in result.findings if finding.line == 2]
        assert evidence and all("Q7" not in text and HIDDEN in text for text in evidence)


def test_an_error_from_a_tool_does_not_repeat_the_secret(tmp_path):
    def broken(target):
        raise RuntimeError(f'could not read the line password = "{SECRET}"')

    result = review_with("security", "bandit", broken, None, str(tmp_path / "settings.py"))

    assert result.status == "failed"
    assert SECRET not in result.error and "could not read" in result.error


def test_other_reviewers_hide_secrets_too(tmp_path):
    parameters = ", ".join(f"p{number}" for number in range(8))
    file = tmp_path / "settings.py"
    file.write_text(f'def send({parameters}, password="{SECRET}"):\n    return p0\n', encoding="utf-8")

    result, = review_maintainability(str(file))

    assert result.findings
    assert SECRET not in result.model_dump_json()
    assert "def send(" in result.findings[0].evidence


def test_a_failed_review_does_not_repeat_the_secret(tmp_path):
    file = tmp_path / "broken.py"
    file.write_text(f'password = "{SECRET}"\ndef broken(:\n', encoding="utf-8")

    for result in review_security(str(file)):
        assert result.status == "failed"
        assert SECRET not in result.model_dump_json()
