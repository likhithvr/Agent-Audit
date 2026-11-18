# Bandit and Semgrep design

## Required design

Both scanners are independent evidence sources in the Security Reviewer. Preserve each tool's native output and configuration. The aggregator produces a provenance-preserving union; it must not hide a scanner failure behind the other tool's success. Use Python static analysis first, on synthetic or explicitly approved source roots.

## Proposed CLI starting points

After pinning and verifying tool versions and adding the benchmark files/local rules:

~~~sh
mkdir -p reports
bandit -r examples/benchmark -f json -o reports/bandit.json
semgrep scan --oss-only --config config/semgrep --metrics off --disable-version-check --strict --error --json --output reports/semgrep.json examples/benchmark
~~~

These are future adapter starting points, not commands validated in this bootstrap. Invoke each independently: a findings return code from the first must not prevent running the second. --error makes Semgrep return 1 on findings. Bandit normally returns 1 for findings; operational errors require separate handling. Inspect raw JSON errors, skipped files, scanned-file counts and return codes together, since valid JSON and exit 0/1 can still contain partial scanning. Keep complete/partial/failed status and errors visible. Do not blanket-ignore statuses with || true or --exit-zero in adapters.

Use subprocess argument arrays, explicit cwd, validated paths, timeouts and output bounds. Never import or execute target code. Retain tool versions, rule/config hashes, corpus revision, intended/actual scope, runtime and error details. Do not use autofix or untrusted validators. Metrics off plus local rules reduces telemetry and remote rule fetching; it is not proof of network isolation.

## Normalization and duplicate handling

Common fields: finding ID, category, relative path, start/end lines, explanation, recommendation, original evidence, tool/agent sources, native rule IDs, native severity/confidence, and optional explicitly mapped common severity. Keep raw JSON separately. Record scanner/version/config/scope metadata at scan level.

Use explicit vulnerability-category/rule equivalence and compatible path/range evidence to deduplicate. Same line alone is insufficient. A confirmed duplicate retains all source findings and their native fields. Keep uncertain matches separate and measurable. Do not turn model guesses into scanner evidence.

## Rule strategy

Commit reviewed local rules in config/semgrep with provenance, license, scope and a stable hash/version in evaluation output. A small eval(...) rule can overlap with Bandit B307 for an adapter smoke check. It is not sufficient security coverage or a fair full-tool benchmark. Select a justified, licensed security ruleset before evaluating tool coverage; avoid changing remote registry defaults between runs.

## Evaluation protocol

1. Freeze a labeled Python corpus commit and independent ground-truth issue IDs, including safe and vulnerable counterparts and multiple issue categories.
2. Record Python/scanner versions, local rules and hashes/licenses, thresholds/suppressions, exclusions, engine, machine, and timeouts.
3. Run Bandit only, Semgrep only, and the normalized/deduplicated union on the same intended files. Verify actual scanned and skipped scope; mark incomplete results.
4. Preserve raw output and match findings to ground truth independently of the deduplication heuristic.
5. Report TP, FP, FN, precision, recall, each tool's unique coverage, overlap, completeness/error rates, scanner runtimes and aggregation time. Mark undefined denominators explicitly. Repeat timed runs consistently.
6. Explain differences and limits without assuming combining tools improves precision or runtime. A union may improve recall while retaining extra false positives.

## Primary references

- [Bandit CLI](https://bandit.readthedocs.io/en/latest/man/bandit.html)
- [Bandit JSON output](https://bandit.readthedocs.io/en/latest/formatters/json.html)
- [Bandit CLI exit implementation](https://github.com/PyCQA/bandit/blob/main/bandit/cli/main.py) - recheck the pinned release, since main can change.
- [Semgrep CLI and exit codes](https://docs.semgrep.dev/cli-reference)
- [Semgrep metrics](https://docs.semgrep.dev/metrics)
- [Semgrep rule syntax](https://docs.semgrep.dev/writing-rules/rule-syntax)

References checked on 2026-11-18. Pin compatible releases and validate the commands before turning them into executable adapters or CI.
