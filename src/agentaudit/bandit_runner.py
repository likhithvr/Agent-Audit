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

    #running bandit and making sure result is in JSON
    result = subprocess.run(
        ["bandit", "-q", "-f", "json", target],
        capture_output=True,
        text=True,
        timeout=60)

    #making sure that bandit actually works. Will output "bandit filed" if it fails
    if result.returncode not in (0, 1):
        raise RuntimeError(f"Bandit failed: {result.stderr}")
    
    #converting bandit's JSON output into python data
    report = json.loads(result.stdout)

    #checking if Bandit encountered scanning errors
    if report["errors"]:
        raise RuntimeError(f"Scan errors: {report['errors']}")

    return report["results"]