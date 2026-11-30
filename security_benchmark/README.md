# AgentAudit: Bandit vs Semgrep comparison fixtures

**Contents:** 20 small Python files, arranged in 10 near-matched pairs (`case_XX_a.py` and `case_XX_b.py`). Exactly one file in each pair contains an **intentionally seeded issue**; the other contains a comparator without that specific issue. The filename and source comments do **not** reveal which is which.

## Ground truth

See `ground_truth.csv` (or `ground_truth.json`) for each file's label, issue category, and **1-based bug line**. Blank `bug_line` means the case was designed as a safe comparator. This is the benchmark's answer key; do not use it to create or tune Semgrep patterns before running a blinded comparison.

The `bandit_rule_to_investigate` column is a *candidate* Bandit rule (not a guarantee that your Bandit version emits that ID or that the finding will be at exactly that line). Semgrep findings depend on the **particular custom rules** you supply. Some safe comparator files can still produce incidental warnings (for example, Bandit's subprocess-import warning B404); judge the **seeded issue**, not whether a file has zero findings of any kind.

## Run both scanners from the repository root

```bash
# Adjust paths if you move the fixture folder.
bandit -r security_benchmark/cases -f json -o bandit_benchmark.json
semgrep scan --config path/to/your/semgrep-rules security_benchmark/cases --json --output semgrep_benchmark.json
```

Bandit may exit with status 1 when findings are present; that is expected. Use the correct Semgrep config path for AgentAudit. Compare results by file, category and nearby line, not simply by a whole-file positive/negative label.

## Suggested evaluation

1. Run each scanner independently *before* reading the answer key.
2. For each of the 10 seeded issues, record whether each scanner found the issue and the matched line(s).
3. For each of the 10 safe comparators, identify alerts that incorrectly flag the **specific paired flaw**. An unrelated valid warning is not automatically a false positive.
4. Separate rule-coverage gaps from false positives. A custom Semgrep pack that does not implement a category has not been tested for that category.
5. Avoid executing vulnerable files as a demonstration. They are intentionally unsafe static-analysis fixtures, not production utilities.

**Dependencies:** Scanning and Python syntax checks do not require executing the files. The YAML pair imports `yaml` (PyYAML) if run. All credentials and hostnames are nonfunctional demonstration values.

**Limitations:** This is a small, hand-authored regression set, not a statistically representative security benchmark. Scanner configuration and rules can change results, and passing these samples does not establish overall vulnerability detection accuracy.
