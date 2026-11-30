# Review workflow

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
Reviewer is available in `develop` following pull request #9. This step currently
invokes its tools, without a testing AI step.

Pass `aggregate=aggregate_reviews` after integrating the Review Aggregator to
receive its report in `state["report"]`. Without that callback, the workflow
returns the individual results. The aggregator branch is a separate dependency;
this change does not include its implementation or a command-line interface.

For deterministic tests, `handlers` supplies a callable for each reviewer and
`ask` supplies a stand-in model. Every handler must return at least one
`ReviewResult` for its own reviewer. Invalid results become visible failures.
Paths outside the project, missing files and empty selections are rejected
before any reviewer runs. Duplicate file paths are reviewed once.
