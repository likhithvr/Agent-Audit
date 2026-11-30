# Single-agent and four-agent comparison

`agentaudit.agent_baseline.review_source` implements two source-only modes:

- `single`: one model call covers Security, Maintainability, Testing and
  Performance. Every finding names its reviewer. The answer is split into four
  `ReviewResult` objects for compatibility; these are classifications of **one
  answer**, not four agent calls. One usage record stores the shared time/tokens.
- `four`: the existing LangGraph workflow runs all four specialized AI steps in
  sequence, including a source-only Testing step. Each role receives its own
  static tool results. The single agent receives their union.

Both use the same configured Gemini model, temperature zero, role definitions,
category vocabulary, code, related files, tool observations, privacy filters,
quote validation and tool-note behavior. Supplied tool results must belong to
the primary file, contain no previous AI annotations, and come from Bandit,
Semgrep, maintainability Ruff, performance Ruff or the loop checker. Failed
static tool results remain visible. Neither mode runs scanners or reviewed code;
collect the static results once before calling both modes.

Testing receives source and any explicitly supplied related files. Pytest and
coverage are intentionally not run, and their results are not invented. All
prompts state this scope. This comparison does not measure the dynamic Testing
Reviewer used on trusted projects in the normal command.

## Fixed generation budget

The default initial output ceiling is 4,096 tokens for each mode: one call with
4,096 for `single`, four calls with 1,024 each for `four`. A different positive
multiple of four can be supplied as `output_token_limit`. Actual usage may be
lower. Different prompts and repeated source context cause different input
token counts; these are measured rather than assumed equal.

As in the existing agents, malformed JSON can trigger one retry per logical
review, using the same per-call limit. Thus JSON retries can double each mode's
initial total ceiling. The Gemini transport also retries a transient HTTP error
once. Usage records count logical calls and returned responses; they do not
count hidden HTTP retries. Missing token metadata or a failed call makes
`usage_complete` false. Token totals then include only known usage and must not
be presented as complete measured cost. Currency spend is not measured.

## Use from Python

Activate the environment and run with `PYTHONPATH=src`. Only synthetic code with
a `SYNTHETIC` marker in every included file's folder may reach the model.

```python
from pathlib import Path

from agentaudit.agent_baseline import review_source
from agentaudit.maintainability_reviewer import review_maintainability
from agentaudit.performance_reviewer import review_performance
from agentaudit.security_reviewer import review_security

file = Path("examples/sample_bank/banking.py").resolve()
tools = [*review_security(file), *review_maintainability(file),
         *review_performance(file)]
single = review_source("single", file, tools)
four = review_source("four", file, tools)
print(single.usage, four.usage)
```

The normal review command and its trusted-test requirement are unchanged. A
`SourceReview` contains results, usage records, source-only scope, budget and
model-review wall time. That wall time excludes precomputed static scans and
aggregation; include the shared scan time separately for end-to-end estimates.
Use the same aggregator after both modes when comparing their final reports.

## Measurement boundaries

This module is the implemented baseline and mode runner. Repeated benchmark
orchestration, resumable request storage, scoring and comparative results are
separate work. A live development smoke check establishes integration only.

Freeze input bytes, prompts, model settings and scoring before measured runs.
Never send the ground-truth labels or rule-investigation hints to the model.
Never enable pytest on the security benchmark snippets. Its authored labels
cover seeded security defects only: findings in the other reviewer domains must
remain available as unscored observations, rather than being labeled false
positives without review. Report failures, rejected findings, retries, latency
and token usage alongside accuracy, and preserve any negative result.

The security agent's allowed AI categories remain unchanged in this checkpoint.
The native scanner category extensions in the separate benchmark-import branch
do not silently change either mode's AI vocabulary.
