import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "config" / "semgrep"
RULE_EXAMPLES = ROOT / "tests" / "semgrep"


def test_semgrep_rules_match_examples():
    #semgrep checks every rule against the "ruleid" and "ok" comments in tests/semgrep
    result = subprocess.run(
        ["semgrep", "scan", "--test", "--json", "--metrics=off", "--disable-version-check",
         "--config", str(RULES), str(RULE_EXAMPLES)],
        capture_output=True,
        text=True,
        timeout=120)

    report = json.loads(result.stdout)
    checks = {}
    for rule_file in report["results"].values():
        checks.update(rule_file["checks"])

    rule_ids = set()
    for rule_file in RULES.glob("*.yml"):
        text = rule_file.read_text(encoding="utf-8")
        rule_ids.update(re.findall(r"^\s*- id: (\S+)", text, re.MULTILINE))

    #semgrep still exits 0 when it tests nothing, so every rule has to appear in the results
    assert rule_ids, "no Semgrep rules found"
    assert set(checks) == rule_ids

    for rule_id, check in checks.items():
        assert check["passed"], f"{rule_id}: {check['matches']}"
        expected = [match["expected_lines"] for match in check["matches"].values()]
        assert any(expected), f"{rule_id} has no unsafe example"

    assert report["config_with_errors"] == []
    assert result.returncode == 0, result.stderr
