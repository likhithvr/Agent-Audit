# Single-agent and four-agent comparison

Recorded scanner and agent measurements, source fingerprints, per-repeat scores
and candidate review are in [the versioned study data](results/security-and-agent-study.json).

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

The baseline implements the two review modes. `agent_evaluation` adds repeated
orchestration, resumable response storage and provisional seeded-taxonomy scoring.
A live development smoke check establishes integration only; measured benchmark
results require a completed study and review of any unmatched observations.

Freeze input bytes, prompts, model settings and scoring before measured runs.
Never send the ground-truth labels or rule-investigation hints to the model.
Never enable pytest on the security benchmark snippets. Its authored labels
cover seeded security defects only: findings in the other reviewer domains must
remain available as unscored observations, rather than being labeled false
positives without review. Report failures, rejected findings, retries, latency
and token usage alongside accuracy, and preserve any negative result.

The security agent's allowed AI categories remain unchanged in this checkpoint.
The native scanner category extensions do not silently change either mode's AI
vocabulary. In particular, weak-cryptography and insecure-tempfile can be reported
by the native scanner but are outside both modes' allowed AI category vocabulary.
AI-only scores over all seven categories include these configured limitations.

## Repeated studies and resuming

After integrating the benchmark importer, baseline and evaluation changes, prepare
the byte-preserving corpus in a new directory and start a study:

```bash
PYTHONPATH=src python -m agentaudit.benchmark_import security_benchmark reports/agent-inputs --revision fbdd50ce718aa6dfb48d4daba14d1dc5d3341013
PYTHONPATH=src python -m agentaudit.agent_evaluation reports/agent-inputs --state reports/agent-study --runs 3
```

Three repeats of 20 files produce 120 mode/file trials and initially 300 model
calls. Malformed JSON may require extra calls. Each repeat generates independent
responses. Mode order alternates by repeat plus sorted case index. Static scans
run once per file and are reused across all repeats; their time is recorded
separately. Each trial runs the same aggregator after validated AI results.

The default minimum interval between new calls is two seconds. Saved service
latency excludes pacing, scans, aggregation and cache replay time. Any retry and
backoff inside the Gemini HTTP client remain included in that call's latency.
The summary's phrase "rate-limit waits" refers to pacing between logical calls.
A service
failure pauses the study after preserving earlier responses. To continue, use
the same input directory, code and settings:

```bash
PYTHONPATH=src python -m agentaudit.agent_evaluation reports/agent-inputs --state reports/agent-study --runs 3 --resume
```

`--max-new-requests 20` can bound new calls in one invocation; it is not part of
the frozen experimental settings. Resuming can omit that limit. A finished trial
is never rerun automatically, including a trial whose AI failed after two invalid
JSON answers. An unfinished trial replays its successfully saved responses and
requests only the missing responses. Cached replies keep their original latency
and token usage and are not new provider calls. Failed service attempts remain
recorded separately even when a later resume succeeds; their token usage is
unknown and total usage is marked incomplete. Provider currency spend is not
measured. The Gemini client's internal HTTP retry is not separately counted.

The study directory contains a frozen manifest, static results, complete request
and response records, trial results with aggregation, failure records and a
summary. Records are checksummed and published atomically. A lock refuses two
simultaneous writers. These are local integrity checks, not signatures. Changes
to input bytes, labels, markers, application source, rules, requirements, active
package versions or experimental settings refuse a resume. Code/source mutation
during a study blocks finalization. Locking currently requires macOS/Linux.

JSON records have `payload` and `sha256` fields. Read verified summary data with
`agentaudit.agent_evaluation.read_record(Path("reports/agent-study/summary.json"))`.
The summary only computes repeat-level comparisons when all planned files for
that mode/repeat have finished. Every original response and every repeat's trial
results remain available for checking the reported counts.

Scores retain the original category and one-line-slack rules. Tool findings stay
in the combined score even when AI notes question them. Results include tools
only, AI only, and tools plus AI per repeat. Here `ai_only` means additional
AI-source findings from a tool-informed step, not an unaided model baseline.
Models are instructed not to repeat tool findings, so these addition-only recall
figures do not measure the model's ability to find tool-detected defects.
All planned files remain in the
denominator when a completed trial has a failed reviewer or static tool, and
such failures make the study partial. Aggregation failures preserve the individual
results and also make it partial. An unmatched scored observation is a provisional
false-positive candidate requiring human review; general naming, testing,
performance and other unlabelled concerns are counted as unscored. These source
files are not real pull requests, and this study does not measure pytest or
coverage behavior on financial applications.

## Cost interpretation

Token counts are the client-recorded prompt and candidate-output fields. The
client does not retain separate provider thinking-token or cache-discount
metadata. Failed requests can also have unreported usage. Treat successful
response totals as known usage, not a complete invoice.

For an optional nominal estimate, Google's published standard paid-tier rates
for Gemini 3.5 Flash-Lite on November 30, 2026 are $0.30 per million input tokens
and $2.50 per million output tokens, including thinking. The free tier is listed
separately. See [Google's pricing](https://aistudio.google.com/docs/pricing#gemini-3.5-flash-lite).
Applying those rates to the two recorded token fields gives a visible-token
list-price estimate only: it excludes unknown failure/thinking usage, discounts
and the account's actual billing tier. Do not describe it as measured spending.
