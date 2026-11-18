# AgentAudit project description

## Short description

AgentAudit is a multi-agent AI-powered code review system for financial software. Four specialized reviewers examine security, maintainability, testing, and performance, with the Security Reviewer integrating both Semgrep and Bandit. A Review Aggregator combines findings, retains evidence, and removes confirmed duplicate issues to produce a structured report with recommended improvements. A human developer reviews the final report and decides whether to approve the code or request changes.

## Goal and proposed MVP

Build a reproducible local Python review workflow before adding hosted features. Accept a trusted local Python source directory; run both static security scanners; preserve raw results; normalize findings; aggregate evidence; and export JSON plus a readable report. Add Maintainability, Testing, and Performance reviewers and coordinate their work through LangGraph after the deterministic scanner slice works. LLM reviewers should explain evidence and limitations rather than inventing test or performance results.

## Components

1. Input validation: approved paths, file limits, and scan scope.
2. Security Reviewer: independent Bandit and Semgrep adapters, normalization, provenance.
3. Maintainability Reviewer: understandable, evidence-linked code-quality observations.
4. Testing Reviewer: test presence/coverage evidence; execution only for trusted tests.
5. Performance Reviewer: potential bottlenecks, clearly distinguished from measured benchmarks.
6. Review Aggregator: conservative duplicate detection, deterministic ordering, JSON/Markdown output.
7. LangGraph coordinator: explicit state, bounded retries, per-reviewer completion/error status.
8. Human decision: approval or requested changes; no automatic merging.

## Evaluation

Compare Bandit only, Semgrep only, and their deduplicated union on the same labeled corpus. Freeze versions, rules, suppressions, scope, machine and revision. Measure detections against independent ground truth, false positives/negatives, overlap, incomplete scans, and runtime. Combined coverage is a hypothesis to test. Detailed protocol: [SCANNER_DESIGN.md](SCANNER_DESIGN.md).

## Decisions and open questions

Confirmed in accessible messages: project name, financial-software context, Python, intended LangGraph coordination, four reviewer roles plus aggregation, pytest/coverage.py, both security scanners, and human approval.

Starter choices proposed here: local-first MVP, src layout, JSON and Markdown reports, main/develop/topic-branch workflow, explicit scan completeness, and synthetic evaluation corpus. These may be revised through issues and recorded decisions.

Unconfirmed: Python and package versions, model provider, precise rubric/deadline, teammate access, deployment, UI, and course policy on AI coding assistance. Do not select a license or publish private material without an explicit project decision.

## Source notes

Reconstructed on 2026-11-18 from the accessible messages in [Presentation preparation](chatgpt-conversation://6acf2116-5774-83ea-9e6e-fca7135f87f8). The earlier assistant linked four Markdown documents and a ZIP, but their sandbox attachment contents and the original uploaded proposal/assignment were not available through this chat. This is a new consistent starter package, not an exact restoration of those files. The course policy itself has not been verified.

Official implementation references: [Bandit CLI](https://bandit.readthedocs.io/en/latest/man/bandit.html), [Semgrep CLI](https://docs.semgrep.dev/cli-reference), and [LangGraph documentation](https://docs.langchain.com/oss/python/langgraph/overview). Verify current APIs and pin versions at implementation time.
