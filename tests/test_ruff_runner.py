from agentaudit import ruff_runner
from agentaudit.ruff_runner import run_ruff
import json
import subprocess
import pytest

# a function with seven inputs, which is more than the limit of five
TOO_MANY_INPUTS = "def settle(a, b, c, d, e, f, g):\n    return a\n"

# eleven separate branches, which is more than the complexity limit of ten
TOO_COMPLEX = (
    "def fee(amount):\n"
    + "".join(f"    if amount == {i}:\n        amount += 1\n" for i in range(11))
    + "    return amount\n"
)


def write_file(folder, name, text):
    file = folder / name
    file.write_text(text, encoding="utf-8")
    return file


def codes(findings):
    return [finding["code"] for finding in findings]


def test_ruff_detects_too_many_inputs(tmp_path):
    file = write_file(tmp_path, "inputs.py", TOO_MANY_INPUTS)

    assert codes(run_ruff(str(file))) == ["PLR0913"]


def test_ruff_detects_a_complex_function(tmp_path):
    file = write_file(tmp_path, "complex.py", TOO_COMPLEX)

    assert "C901" in codes(run_ruff(str(file)))


def test_ruff_scans_clean_code(tmp_path):
    file = write_file(tmp_path, "safe.py", "def add(a, b):\n    return a + b\n")

    assert run_ruff(str(file)) == []


def test_ruff_accepts_newer_python_syntax(tmp_path):
    code = "def kind(value):\n    match value:\n        case 1:\n            return 'one'\n    return 'other'\n"
    file = write_file(tmp_path, "newer.py", code)

    assert run_ruff(str(file)) == []


def test_ruff_invalid_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        run_ruff(str(tmp_path / "nonexistent.py"))


def test_ruff_rejects_directory(tmp_path):
    with pytest.raises(ValueError):
        run_ruff(str(tmp_path))


def test_ruff_syntax_error_is_not_a_finding(tmp_path):
    file = write_file(tmp_path, "broken.py", "def broken(:\n    pass\n")

    with pytest.raises(RuntimeError, match="not valid Python"):
        run_ruff(str(file))


def test_ruff_ignores_noqa_comments(tmp_path):
    #code under review must not be able to hide its own findings
    code = "# ruff: noqa\ndef settle(a, b, c, d, e, f, g):  # noqa\n    return a\n"
    file = write_file(tmp_path, "silenced.py", code)

    assert codes(run_ruff(str(file))) == ["PLR0913"]


def test_ruff_ignores_the_reviewed_projects_settings(tmp_path):
    settings = '[tool.ruff]\nexclude = ["inputs.py"]\n[tool.ruff.lint.pylint]\nmax-args = 99\n'
    write_file(tmp_path, "pyproject.toml", settings)
    file = write_file(tmp_path, "inputs.py", TOO_MANY_INPUTS)

    assert codes(run_ruff(str(file))) == ["PLR0913"]


@pytest.mark.parametrize("name", ["notes.md", "pyproject.toml", "notebook.ipynb", "stub.pyi", "script"])
def test_ruff_only_accepts_python_files(tmp_path, name):
    #ruff skips its python checks for these names and would report nothing
    file = write_file(tmp_path, name, TOO_MANY_INPUTS)

    with pytest.raises(RuntimeError, match="not a Python file"):
        run_ruff(str(file))


@pytest.mark.parametrize("name", ["window.pyw", "UPPER.PY"])
def test_ruff_checks_other_python_file_names(tmp_path, name):
    file = write_file(tmp_path, name, TOO_MANY_INPUTS)

    assert codes(run_ruff(str(file))) == ["PLR0913"]


def test_ruff_counts_inputs_that_start_with_an_underscore(tmp_path):
    #renaming inputs must not hide them
    file = write_file(tmp_path, "hidden.py", "def settle(_a, _b, _c, _d, _e, _f):\n    return 0\n")

    assert codes(run_ruff(str(file))) == ["PLR0913"]


def test_ruff_handles_a_name_starting_with_a_hyphen(tmp_path, monkeypatch):
    write_file(tmp_path, "-inputs.py", TOO_MANY_INPUTS)
    monkeypatch.chdir(tmp_path)

    assert codes(run_ruff("-inputs.py")) == ["PLR0913"]


def fake_ruff(monkeypatch, stdout="[]", stderr="", returncode=0, error=None):
    # replaces the real ruff process so failures can be tested reliably
    def run(command, **options):
        if error:
            raise error
        return subprocess.CompletedProcess(command, returncode, stdout=stdout, stderr=stderr)

    monkeypatch.setattr(ruff_runner.subprocess, "run", run)


@pytest.mark.parametrize("problem, message", [
    ({"error": FileNotFoundError(2, "No such file or directory", "ruff")}, "not installed"),
    ({"error": PermissionError(13, "Permission denied", "ruff")}, "could not be started"),
    ({"error": subprocess.TimeoutExpired("ruff", 60)}, "timed out"),
    ({"returncode": 2, "stderr": "bad option"}, "Ruff failed"),
    #ruff only warns when it cannot read a file, then reports nothing
    ({"stderr": "warning: Failed to lint x.py: Permission denied"}, "Scan errors"),
    ({"stdout": "not json"}, "unexpected output"),
    ({"stdout": "{}"}, "unexpected output"),
    ({"stdout": "[{}]"}, "unexpected output"),
    ({"stdout": json.dumps([{"code": "invalid-syntax"}]), "returncode": 1}, "Scan errors"),
])
def test_ruff_problems_are_not_clean(tmp_path, monkeypatch, problem, message):
    file = write_file(tmp_path, "safe.py", "x = 1\n")
    fake_ruff(monkeypatch, **problem)

    with pytest.raises(RuntimeError, match=message):
        run_ruff(str(file))


def test_other_checks_can_be_selected(tmp_path):
    file = tmp_path / "payments.py"
    file.write_text(
        "def large(values, a, b, c, d, e, f):\n"
        "    result = []\n"
        "    for value in values:\n"
        "        if value:  # noqa\n"
        "            result.append(value)\n"
        "    return result\n",
        encoding="utf-8")

    assert [item["code"] for item in run_ruff(str(file), ("PERF401",))] == ["PERF401"]
    assert [item["code"] for item in run_ruff(str(file))] == ["PLR0913"]
