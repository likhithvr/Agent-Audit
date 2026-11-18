# Student build guide

## Before your first coding session

1. Review the setup pull request and merge it into develop when the team agrees.
2. Read the project description, CLAUDE.md and task plan together. Check the real assignment rubric and course AI policy; the earlier chat does not establish permission.
3. Confirm both teammates have the intended repository access. Choose Python and compatible package versions in M0 before committing dependency pins.
4. Keep private financial data, credentials and real customer code out of all examples and prompts.

## Get your local copy

~~~sh
git clone https://github.com/likhithvr/Agent-Audit.git
cd Agent-Audit
git switch develop
python3 -m venv .venv
source .venv/bin/activate
~~~

Windows PowerShell activation is .venv\Scripts\Activate.ps1. Git authentication and Python must already be configured. The bootstrap deliberately does not pretend dependencies or application commands exist; M0 adds verified install instructions and pins. A virtual environment does not make untrusted programs safe to run.

## First useful demonstration

Create a tiny, synthetic Python input with one known weakness and a safe counterpart; do not execute the vulnerable example. Install the versions agreed in M0, write a reviewed local Semgrep smoke rule, and run Bandit and Semgrep independently on the same folder. Save each JSON report under ignored reports/, inspect the evidence, then build adapters that reproduce those outputs. See SCANNER_DESIGN.md for proposed commands and exit-status handling. An eval smoke rule tests plumbing; it is not a full security ruleset or sufficient benchmark.

## Share work between two teammates

One teammate can own Bandit/Semgrep adapters and scanner fixtures. The other can own shared contracts, aggregation and report rendering; agree on the contract together first. Review each other's small pull requests. After the scanner slice works, divide the remaining reviewers and graph coordination without changing the common schema independently.

~~~sh
git switch develop
git pull --ff-only
git switch -c feat/security-scanners
# Make and verify a focused change.
git add <specific-files>
git commit -m "feat: add scanner adapter"
git push -u origin feat/security-scanners
~~~

Open a pull request with base develop, link the issue, explain checks, and request your teammate's review. Refresh from develop before starting the next task. Promote reviewed milestones from develop to main. Do not force-push shared branches.

## Working with an AI coding assistant

Start with: "Read CLAUDE.md, docs/DEVELOPMENT_WORKFLOW.md and the linked issue. Implement only the next milestone, preserve both Bandit and Semgrep, write meaningful checks, and explain the result. Do not execute submitted code or add UI/GitHub automation before the local scanner path works."

Inspect every change, verify the actual commands, and understand what you submit. Never paste credentials or private source into a model without an explicit data-handling decision.

## Prepare the final presentation

Show one input moving through all reviewer roles, aggregation and a human decision. Demonstrate one incomplete/error case so the audience sees that scanner failures are visible. Present measured Bandit-only, Semgrep-only and combined results with the corpus, versions, local rules, overlap, false positives/negatives and timing. Explain limits and what you would build next. The project should support your claims with saved, reproducible evidence.
