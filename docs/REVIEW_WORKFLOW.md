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
