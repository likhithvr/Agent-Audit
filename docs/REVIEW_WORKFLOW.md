# Review workflow

## Run from the terminal

Activate the virtual environment and install `requirements.txt`. From the repository
root, run the trusted sample with tools only:

```bash
PYTHONPATH=src python -m agentaudit examples/sample_bank banking.py --trusted-tests --tools-only
```

Omit `--tools-only` to include all four AI reviewers using the Gemini key in `.env`:

```bash
PYTHONPATH=src python -m agentaudit examples/sample_bank banking.py --trusted-tests
```

The command prints results and saves a new JSON file under `reports/`. Set
`--output reports/my-run.json` to choose a name; existing files are never replaced.
Output contains statuses, findings, run settings, elapsed time and AI usage records.
Raw scanner payloads are omitted; common password patterns are hidden in exports.
These filters are heuristic and do not make arbitrary test output safe to publish.

Return codes are 0 for a complete run including aggregation, 1 for partial or failed
runs, and 2 for invalid arguments or unusable output paths. Findings themselves do
not imply approval or rejection: the decision remains waiting for human review.
Without `--trusted-tests`, the Testing Reviewer is refused explicitly. The command
still saves the other results and returns 1.

The command automatically uses `agentaudit.review_aggregator` when that module is
available. Until its branch is merged, reviewer results are saved with aggregation
marked `not_available` and overall status `partial`. A broken aggregator or report
formatter also leaves the individual results available in JSON.

## Review a Git commit

Use the root directory of a local Git repository and a commit already available
there. The command reads an isolated snapshot without switching branches or using
dirty working files:

```bash
PYTHONPATH=src python -m agentaudit /path/to/bank-repo --commit HEAD --base HEAD~1 --trusted-tests --tools-only --output reports/change.json
```

Replace `/path/to/bank-repo` with your trusted synthetic project. `--base` compares
two resolved commits and selects changed Python files still present in the head.
Without `--base`, all Python files at `--commit` are eligible. Positional filenames
can narrow this selection. Tests still run once on the full snapshot. Remove
`--tools-only` to include AI, with the usual synthetic markers.

Reports include full commit IDs, changed filenames and SHA-256 input hashes. The
snapshot is removed afterward; finding paths are displayed as
`repository@commit/file.py`. Git export-ignore/export-subst attributes and local
replace refs cannot change the snapshot. Symlinks, submodules, ambiguous filenames,
more than 1,000 files or snapshots over 20 MB are refused before reviewing.

Deleted Python files and eligible Python files omitted by an explicit selection
are listed for manual review and make the run partial. A change with no available
Python files is refused. Non-Python changes are outside the reviewers' scope.
If tracked snapshot inputs change while tests run, the run is marked partial.
Tests requiring a `.git` directory may fail: the snapshot contains tracked files,
not repository administration data.

## Audit history and human decisions

Each saved run appends a `review_completed` event to `audit.jsonl` beside its output.
Use `--audit reports/another-audit.jsonl` to choose another history. The event binds
the run ID and commit to the exact saved report's SHA-256 hash. A run never records
approval automatically.

After reading the findings, the human reviewer can approve or reject the report:

```bash
PYTHONPATH=src python -m agentaudit decide reports/change.json --decision approve --reviewer "Your name" --reason "Reviewed the findings and evidence"
PYTHONPATH=src python -m agentaudit history --audit reports/audit.jsonl
```

Approval of partial or failed runs requires an explicit `--allow-partial` override
and a reason. Rejection does not require that override. The report must match a
logged run and may have only one decision; run a new review after making fixes.
The decision is appended to history, leaving the original report and its hash
unchanged. The original report continues to show that it awaited human review;
the history command displays the later decision.

The local JSONL history uses sequence numbers, linked hashes, file locking and
flushed writes. Changed entries or a truncated record block further appends.
History verifies the event chain; deciding also checks the current report hash.
This is a local integrity check, not an authenticated identity or signed ledger:
someone who controls the file could rewrite the whole chain. Reviewer names are
self-reported. Locking currently targets macOS/Linux (`fcntl`).

Audit paths and existing history are checked before running tools. If recording
the final event fails, the saved report is retained and the command returns 1 with
an audit error. Existing report files are never overwritten.

## Use from Python

`agentaudit.workflow.run_review` coordinates reviewer results using LangGraph.
It runs Security, Maintainability, Testing and Performance in that order. Static
reviewers run on each selected file; Testing runs once on the project directory.
A reviewer failure is recorded without throwing away other reviewers' results.

```python
from agentaudit.workflow import run_review

state = run_review("examples", ["payment_test.py"])
for result in state["results"]:
    print(result.reviewer, result.tool, result.status)
```

Install `requirements.txt` and activate the project environment first. AI calls
require the Gemini key and a `SYNTHETIC` marker in the selected file's folder.
These calls use the existing reviewer agents and their quote checks.

Testing executes project code. It is refused by default. Set
`trusted_tests=True` only for the team's trusted sample projects. The Testing
Reviewer is available in `develop` following pull request #9. The testing agent
runs pytest and coverage once for the project, then runs the AI step for each
selected source file. Its results contain the two tool results followed by one
`llm` result per source file. A failed AI step keeps the tool results.

Once pytest finishes with a valid test-case report, its output and pass/skip
counts are preserved if coverage JSON generation later times out, cannot start,
fails or produces unusable data. Coverage is then a failed tool result while the
completed pytest result retains any failed/skipped-test findings. The aggregator
reports a partial review. A completed pytest tool result can contain failing
tests; inspect its findings. Invalid output bytes are replaced for display, and
source evidence follows Python's newline-based line numbering, including files
containing form feeds.

The testing agent provides related `test_*.py`, `*_test.py` and `conftest.py` files
as context. Hidden folders, virtual environments and build outputs are excluded.
Every file sent needs a `SYNTHETIC` marker in its own directory, including files
in a separate tests folder. A test symlink pointing outside the project is refused
as AI context.
The combined request is limited to 60,000 characters. An unavailable or oversized
context is a visible failed AI step, rather than a review with no problems.

Coverage paths are normalized to full paths. Each source review receives only its
own findings and project-level findings; AI notes are copied back without
duplicating the original findings. Quoted evidence is checked against the selected
source file, not the related tests. Custom pytest discovery is not reconstructed,
and the model is told that the provided test context may be incomplete.

Pass `aggregate=aggregate_reviews` after integrating the Review Aggregator to
receive its report in `state["report"]`. Without that callback, the workflow
returns the individual results. The aggregator implementation is a separate
dependency; the command above loads it automatically when available.

Set `use_ai=False` to run tools only from Python. This skips all model calls while
keeping the same scanner settings. Executing tests still requires `trusted_tests=True`.

For deterministic tests, `handlers` supplies a callable for each reviewer and
`ask` supplies a stand-in model. Every handler must return at least one
`ReviewResult` for its own reviewer. Invalid results become visible failures.
Paths outside the project, missing files and empty selections are rejected
before any reviewer runs. Duplicate file paths are reviewed once.
