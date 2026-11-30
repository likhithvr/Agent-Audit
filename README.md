# Agent-Audit

AgentAudit reviews Python financial-software examples for security, maintainability,
testing and performance concerns. Four specialized reviewers run tools followed by
an AI step. LangGraph coordinates the reviewers and keeps partial failures visible.

The Security Reviewer uses both **Bandit and Semgrep**. The other reviewers use
Ruff, static loop checks, pytest and coverage.py. A human makes the final decision.
When the Review Aggregator module is available, the run command includes its report;
otherwise it saves the individual results and marks aggregation unavailable.

## Stack

- Python
- LangGraph
- Bandit and Semgrep
- Ruff and Pydantic
- pytest and coverage.py
- Gemini API (optional in tools-only mode)

## Project structure

~~~text
src/agentaudit/    Application source
tests/            Tests and fixtures
config/semgrep/   Semgrep rules and configuration
examples/         Synthetic review inputs
docs/             Project documentation
~~~

## Development

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest
```

Run the trusted synthetic banking example without AI:

```bash
PYTHONPATH=src python -m agentaudit examples/sample_bank banking.py --trusted-tests --tools-only
```

Remove `--tools-only` to include AI. Add `GEMINI_API_KEY=your-key` to the ignored
`.env` file first. Only synthetic files in folders containing a `SYNTHETIC` marker
are sent to the service. Never put a real key in Git. Tests execute project code;
use `--trusted-tests` only on the team's trusted examples.

Results are saved to a new file in `reports/`. Partial runs, including an unavailable
aggregator, are saved with a nonzero exit code. Findings await human review.

Use develop for integration and topic branches for focused changes. Keep main stable.

- [Project overview](docs/PROJECT_DESCRIPTION.md)
- [Development workflow](docs/DEVELOPMENT_WORKFLOW.md)
- [Run command and reviewer workflow](docs/REVIEW_WORKFLOW.md)
