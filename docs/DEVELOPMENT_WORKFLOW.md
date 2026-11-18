# Development workflow

Work through these milestones in order. Each starts with a linked issue, a small topic branch from develop, and a read of the cited references. Copy documented public API patterns for the pinned versions; do not invent APIs. Merge reviewed milestones to develop, then promote demonstrations to main.

## M0 - Verify requirements and development environment

Read PROJECT_DESCRIPTION.md and the actual course rubric when available. Decide supported Python and compatible dependency versions; pin tools/dependencies; create installable package metadata and one reproducible development setup. Confirm teammate access and AI-use policy. References: official [Python venv](https://docs.python.org/3/library/venv.html), [packaging guide](https://packaging.python.org/en/latest/tutorials/packaging-projects/), Bandit and Semgrep CLI docs linked in SCANNER_DESIGN.md.

Verify: fresh environment setup, recorded version output, agreed scope and decisions. Avoid claiming historical proposal contents have been recovered.

## M1 - Define common review contracts

Implement typed finding, provenance, scan status, review state and report contracts. See CLAUDE.md and SCANNER_DESIGN.md. Verify serialization, required evidence, path normalization, deterministic ordering, and complete/partial/failed representation. Do not imply that empty findings proves successful scanning.

## M2 - Implement both scanner adapters

Follow each pinned tool's documented JSON CLI. Add missing-tool/timeout/output bounds, separate process status from findings, capture errors and skipped files, and preserve raw JSON. Use local Semgrep rules with recorded provenance. Verify clean, vulnerable, malformed, partial and failure fixtures for both tools. A single scanner failure must not stop the other scanner or produce a clean report. See official Bandit/Semgrep CLI references.

## M3 - Normalize and aggregate the security slice

Map native fields explicitly and retain original severities, rule IDs, ranges, and tool sources. Deduplicate only with justified equivalence. Render JSON plus readable Markdown. Verify overlapping and distinct issues on one line, duplicate-source retention, stable output, and incomplete-scan banners. See SCANNER_DESIGN.md.

## M4 - Add the three other reviewers

Implement Maintainability, Testing and Performance reviewers with bounded, evidence-linked outputs under the same contract. Use mocks before external model calls. Read [pytest](https://docs.pytest.org/en/stable/) and [coverage.py](https://coverage.readthedocs.io/) documentation before adding trusted test measurements. Verify role-specific examples, unavailable evidence, invalid model output and reviewer failures. Do not execute submitted code or present hypothetical performance findings as measured facts.

## M5 - Coordinate with LangGraph

Read the current [LangGraph overview](https://docs.langchain.com/oss/python/langgraph/overview) and [graph API](https://docs.langchain.com/oss/python/langgraph/graph-api) for pinned versions. Copy documented state/node/edge patterns to coordinate reviewers and aggregation. Verify all-role success, one-role failure, timeout/retry limits and explicit incomplete status. No graph node may silently approve code or merge changes.

## M6 - Human review and local demonstration

Provide a simple documented local interface and reports with evidence, recommendations, completeness and a human decision step. Verify an end-to-end synthetic example, clean input, and failure case. A UI and GitHub integration are optional follow-ups after the local acceptance criteria pass.

## M7 - Compare tools and measure results

Freeze and run the evaluation described in SCANNER_DESIGN.md. Verify ground-truth matching and denominators, identical intended scope, actual scanned/skipped files, independent runs and combined deduplication. Store curated results with provenance and no secrets. Do not conclude the union is superior without evidence.

## M8 - Final verification and presentation

Reproduce setup and demonstration from a fresh environment, run meaningful project tests, review docs against implemented behavior and official APIs, record limitations, and have a teammate explain the design. Add CI using the actual proven local commands and then configure required checks using their exact reported names. Keep dangerous benchmark fixtures out of production security gates. Deliver the comparison and human-review demonstration; no fabricated results.

## Definition of done for every issue

Acceptance criteria passed, focused diff reviewed, checks honestly reported, docs updated, no secret data, both scanner requirements preserved, and limitations visible. If a milestone is blocked, document the blocker and a reproducible next action instead of skipping acceptance criteria.
