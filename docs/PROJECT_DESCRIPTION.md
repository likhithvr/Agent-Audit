# Project overview

AgentAudit is a multi-agent code review system for financial software. Four reviewers examine security, maintainability, testing, and performance. The Security Reviewer uses both Bandit and Semgrep, and a Review Aggregator combines the findings into a structured report. A human developer reviews the report and makes the final decision.

## Planned components

- Security Reviewer: Bandit and Semgrep integration.
- Maintainability Reviewer: code quality and maintainability observations.
- Testing Reviewer: test quality and coverage evidence.
- Performance Reviewer: potential performance concerns.
- Review Aggregator: combined findings, provenance, and duplicate handling.
- LangGraph coordination: shared review state and reviewer execution.

## Starting point

The repository contains the initial structure and project documentation. Implementation will begin with the Python development setup and a local security-scanning workflow. UI, hosting, and GitHub automation can be considered after the core workflow is established.

## Scanner evaluation

Compare Bandit alone, Semgrep alone, and both combined using the same synthetic inputs and fixed tool configurations. Preserve each scanner's output and measure detection coverage, overlap, false positives, failures, and runtime. The combined approach should be assessed using measured results.

## References

- [Bandit documentation](https://bandit.readthedocs.io/)
- [Semgrep documentation](https://docs.semgrep.dev/)
- [LangGraph documentation](https://docs.langchain.com/oss/python/langgraph/overview)
