import ast
import io
import json
import re
import subprocess
import tokenize
import unicodedata
from pathlib import Path

# the project's own Semgrep rules
RULES_DIR = Path(__file__).resolve().parents[2] / "config" / "semgrep"


def check_source(target_path, target):
    #semgrep can report nothing for code it reads differently from python,
    #so these files are rejected. parsing only reads the code and never runs it
    try:
        source = target_path.read_bytes()
        encoding = tokenize.detect_encoding(io.BytesIO(source).readline)[0]
        ast.parse(source)
        tokens = list(tokenize.tokenize(io.BytesIO(source).readline))
    except OSError as error:
        raise RuntimeError(f"Scan errors: {target} cannot be read: {error}") from error
    except (SyntaxError, ValueError, RecursionError, MemoryError) as error:
        raise RuntimeError(f"Scan errors: {target} is not valid Python: {error}") from error

    if encoding not in ("utf-8", "utf-8-sig", "ascii"):
        raise RuntimeError(f"Scan errors: {target} uses the unsupported encoding {encoding}")

    #a carriage return without a line feed ends a line in python but not in semgrep
    if re.search(rb"\r(?!\n)", source):
        raise RuntimeError(f"Scan errors: {target} has unsupported line endings")

    #python treats some look-alike characters in names as ordinary letters
    for token in tokens:
        if token.type == tokenize.NAME and unicodedata.normalize("NFKC", token.string) != token.string:
            raise RuntimeError(f"Scan errors: {target} has look-alike characters on line {token.start[0]}")


def run_semgrep(target, rules=RULES_DIR):
    #this function will run semgrep on one Python file and return its findings

    target_path = Path(target)

    if not target_path.is_file():
        if not target_path.exists():
            raise FileNotFoundError(f"Semgrep scan target does not exist: {target}")

        raise ValueError(f"Semgrep scan target must be a file: {target}")

    #an absolute path can never be mistaken for a command option
    target_path = target_path.resolve()

    check_source(target_path, target)

    #--disable-nosem stops "nosemgrep" comments in the scanned code from hiding findings
    command = [
        "semgrep", "scan", "--json",
        "--metrics=off", "--disable-version-check",
        "--disable-nosem", "--no-rewrite-rule-ids",
        "--config", str(rules),
        "--", str(target_path),
    ]

    try:
        result = subprocess.run(
            command, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=60)
    except FileNotFoundError as error:
        raise RuntimeError("Semgrep is not installed or not on PATH") from error
    except OSError as error:
        raise RuntimeError(f"Semgrep could not be started: {error}") from error
    except subprocess.TimeoutExpired as error:
        raise RuntimeError(f"Semgrep timed out after {error.timeout} seconds") from error

    #without --error, semgrep exits 0 even when it has findings
    if result.returncode != 0:
        details = result.stderr or result.stdout
        raise RuntimeError(f"Semgrep failed with exit code {result.returncode}: {details}")

    #converting semgrep's JSON output into python data
    try:
        report = json.loads(result.stdout)
        findings = report["results"]
        errors = report["errors"]
        skipped_rules = report.get("skipped_rules", [])
        scanned = [Path(path).resolve() for path in report["paths"]["scanned"]]
        if not isinstance(findings, list) or not isinstance(errors, list):
            raise TypeError("results and errors must be lists")
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        raise RuntimeError(f"Semgrep returned unexpected output: {error!r}") from error

    #errors or skipped rules mean the scan is incomplete
    if errors or skipped_rules:
        raise RuntimeError(f"Scan errors: {errors or skipped_rules}")

    #a skipped file has no findings and no errors, so confirm it was really scanned
    if target_path not in scanned:
        raise RuntimeError(f"Semgrep did not scan the target: {target}")

    return findings
