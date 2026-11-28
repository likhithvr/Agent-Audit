import subprocess
import json
from pathlib import Path

def run_bandit(target):
    #this function will run bandit given a target file as the input parameter
    
    target_path = Path(target)

    if not target_path.is_file():
        if not target_path.exists():
            raise FileNotFoundError( f"Bandit scan target does not exist: {target}")
        
        raise ValueError(
            f"Bandit scan target must be a file: {target}")

    #converting the target to an absolute path
    target_path = target_path.resolve()

    #running bandit and making sure result is in JSON
    try:
        result = subprocess.run(
            [
                "bandit",
                "-q",
                "-f", "json",
                "-x", "",
                "--ignore-nosec",
                str(target_path),
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )

    except FileNotFoundError as error:
        raise RuntimeError("Bandit is not installed") from error

    except subprocess.TimeoutExpired as error:
        raise RuntimeError("Bandit scan timed out") from error

    except OSError as error:
        raise RuntimeError("Bandit could not be started") from error

    #making sure that bandit actually works. Will output "bandit filed" if it fails
    if result.returncode not in (0, 1):
        raise RuntimeError(f"Bandit failed: {result.stderr}")
    
    #converting bandit's JSON output into python data
    try:
        report = json.loads(result.stdout)

    except (json.JSONDecodeError, TypeError) as error:
        raise RuntimeError("Bandit returned invalid JSON output") from error
    
    if (
    not isinstance(report, dict)
    or not isinstance(report.get("errors"), list)
    or not isinstance(report.get("results"), list)):
        raise RuntimeError("Bandit returned an unexpected JSON report")

    #checking if Bandit encountered scanning errors
    if report["errors"]:
        raise RuntimeError(f"Scan errors: {report['errors']}")

    #detecting Bandit checks that crashed during analysis
    if "Bandit internal error" in result.stderr:
        raise RuntimeError(f"Scan errors: {result.stderr}")

    return report["results"]