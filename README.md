# Agent-Audit

Agent Audit is a Multi-Agent code review system that is designed to improve security, maintainability, testing, and performance of financial software applications. This system uses four specalized AI agents to analyze code.

The Security Reviewer integrates both **Bandit and Semgrep**. A Review Aggregator combines findings into a structured report for a human developer to review.

## Planned stack

- Python
- LangGraph
- Bandit and Semgrep
- pytest and coverage.py

## Project structure

~~~text
src/agentaudit/    Application source
tests/            Tests and fixtures
config/semgrep/   Semgrep rules and configuration
examples/         Synthetic review inputs
docs/             Project documentation
~~~

## Development

The project is in its initial setup stage. Dependency configuration and installation instructions will be added with the first implementation changes.

Use develop for integration and topic branches for focused changes. Keep main stable.

- [Project overview](docs/PROJECT_DESCRIPTION.md)
- [Development workflow](docs/DEVELOPMENT_WORKFLOW.md)
