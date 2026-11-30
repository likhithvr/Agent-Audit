import json
import subprocess
from pathlib import Path

from agentaudit.semgrep_runner import check_source

# the maintainability checks:
#   C901     the function is too complex (many paths through it)
#   PLR0911  too many return statements
#   PLR0912  too many branches
#   PLR0913  too many arguments
#   PLR0915  too many statements (a very long function)
RULES = ("C901", "PLR0911", "PLR0912", "PLR0913", "PLR0915")


def run_ruff(target, rules=RULES):
    #this function will run ruff on one Python file and return its findings.
    #other reviewers can ask for different checks

    target_path = Path(target)

    if not target_path.is_file():
        if not target_path.exists():
            raise FileNotFoundError(f"Ruff scan target does not exist: {target}")

        raise ValueError(f"Ruff scan target must be a file: {target}")

    #an absolute path can never be mistaken for a command option
    target_path = target_path.resolve()

    #ruff skips its python checks for other file names and would report nothing
    if target_path.suffix.lower() not in (".py", ".pyw"):
        raise RuntimeError(f"Scan errors: {target} is not a Python file")

    #rejects broken files and files that tools would read differently from python
    check_source(target_path, target)

    #--isolated ignores settings in the reviewed project and --ignore-noqa stops
    #comments in the code from hiding findings
    command = [
        "ruff", "check", "--isolated", "--no-cache", "--ignore-noqa",
        "--target-version", "py313",
        #only a lone "_" is skipped, so renaming inputs to "_a" cannot hide them
        "--config", "lint.dummy-variable-rgx='^_$'",
        "--output-format", "json",
        "--select", ",".join(rules),
        "--", str(target_path),
    ]

    try:
        result = subprocess.run(
            command, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=60)
    except FileNotFoundError as error:
        raise RuntimeError("Ruff is not installed or not on PATH") from error
    except OSError as error:
        raise RuntimeError(f"Ruff could not be started: {error}") from error
    except subprocess.TimeoutExpired as error:
        raise RuntimeError(f"Ruff timed out after {error.timeout} seconds") from error

    #ruff exits 0 with no findings and 1 with findings
    if result.returncode not in (0, 1):
        raise RuntimeError(f"Ruff failed with exit code {result.returncode}: {result.stderr}")

    #ruff only warns when it cannot read a file, and then reports nothing
    if "Failed to lint" in result.stderr:
        raise RuntimeError(f"Scan errors: {result.stderr}")

    #converting ruff's JSON output into python data
    try:
        findings = json.loads(result.stdout)
        if not isinstance(findings, list):
            raise TypeError("findings must be a list")
        found_codes = [finding["code"] for finding in findings]
    except (ValueError, KeyError, TypeError) as error:
        raise RuntimeError(f"Ruff returned unexpected output: {error!r}") from error

    #anything outside the selected checks, such as a syntax error, means the scan failed
    if any(code not in rules for code in found_codes):
        raise RuntimeError(f"Scan errors: {findings}")

    return findings
