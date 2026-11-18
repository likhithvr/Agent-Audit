# Preliminary task plan

This is the canonical ordered backlog. GitHub issues can group related milestones; each issue must link to its acceptance criteria here. All tasks are unassigned until the team divides work. No deadlines or time estimates were agreed in the recovered conversation.

- [ ] **M0 - Confirm requirements and pin development environment.** Record the real rubric/AI policy, supported Python and compatible dependencies; add installable package metadata and verified setup commands; confirm teammate access. Done when a fresh environment reproduces setup and versions.
- [ ] **M1 - Define typed contracts and scan statuses.** Finding/provenance/scan/review/report models, explicit severity mappings, stable serialization. Done when schema and completeness tests pass.
- [ ] **M2 - Build both Bandit and Semgrep adapters.** Independent bounded execution, raw JSON, local rules/provenance, complete/partial/failed results. Done when clean/findings/malformed/missing-tool/timeout/partial tests pass for each. Depends on M0-M1.
- [ ] **M3 - Normalize, deduplicate and render reports.** Preserve all sources, conservative equivalence, deterministic JSON/Markdown. Done when duplicates, distinct same-line issues and incomplete scans render correctly. Depends on M2.
- [ ] **M4 - Implement Maintainability, Testing and Performance reviewers.** Evidence-linked output, mockable model boundary, trusted testing metrics only. Done when role examples, invalid output and reviewer failures are tested. Depends on M1 and stable security slice.
- [ ] **M5 - Add LangGraph coordination.** Explicit state, role nodes, bounded retries, partial-result propagation. Done when full success and one-node failure integration tests pass. Depends on M3-M4.
- [ ] **M6 - Deliver a local human-review demonstration.** Document input/report interface and human approval/change-request boundary. Done when fresh setup can reproduce synthetic success and error examples. Depends on M5.
- [ ] **M7 - Evaluate Bandit-only, Semgrep-only and combined results.** Labeled corpus, frozen rules/config/scope, precision/recall, overlap, completeness and timing. Done when evidence and calculations are reproducible. Depends on M3; can develop corpus in parallel after M1.
- [ ] **M8 - Verify release and presentation.** Fresh-environment demonstration, relevant project tests, current docs, measured comparison and limitations. Add real CI and require exact existing checks only after they report successfully. Depends on M6-M7.

See DEVELOPMENT_WORKFLOW.md for phase references and verification. UI, hosted services, automatic GitHub reviews and deployment remain follow-up decisions.
