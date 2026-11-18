# AgentAudit

## Project context

AgentAudit is a Python multi-agent code review system for financial software. The planned reviewers cover Security, Maintainability, Testing, and Performance. A Review Aggregator combines findings into a structured report for a human developer.

The Security Reviewer uses **both Bandit and Semgrep**. Preserve each scanner's evidence and source identifiers when combining results. Compare Bandit-only, Semgrep-only, and combined results before making claims about improved coverage.

## Planned stack

- Python for the application.
- LangGraph for reviewer coordination.
- Bandit and Semgrep for static security analysis.
- pytest and coverage.py for project testing.

Dependency versions and package configuration will be selected during initial implementation.

## Structure

- src/agentaudit/: application source.
- tests/: project tests and curated fixtures.
- config/semgrep/: local Semgrep rules and configuration.
- examples/: synthetic review inputs.
- docs/: project overview and development workflow.

## Engineering conventions

Keep changes focused. Document decisions that affect the design. Use clear module boundaries for scanner integration, reviewers, orchestration, aggregation, and reporting as they are introduced. Preserve scanner provenance and report scan errors separately from findings; an incomplete scan must not appear clean.

Do not execute submitted code as part of static analysis. Use bounded subprocess calls with argument lists and validated paths. Keep credentials, private financial data, and generated reports out of version control. Use synthetic examples.

Use topic branches from develop and pull requests for integration. Keep main stable. Add meaningful tests alongside implementation and keep setup instructions aligned with the actual package configuration.
