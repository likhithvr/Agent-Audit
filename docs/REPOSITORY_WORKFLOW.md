# Repository collaboration policy

Use main for reviewed demonstration milestones, develop for integration, and short-lived topic branches from develop for issues. The bootstrap changes are reviewed through chore/repository-bootstrap. Create implementation branches when work begins so they start from the merged scaffold; suggested names are feat/security-scanners, feat/reviewers, and feat/aggregator.

Open topic pull requests to develop, link an issue, state the acceptance criteria and actual checks, and have the teammate review. Promote a tested milestone from develop to main. Avoid force pushes and deletion of shared branches. Do not require CI check names before real workflows exist and have reported.

If the account plan supports enforcement, protect exact main and develop with pull requests, conversation resolution, blocked force pushes/deletion, and one approval once a teammate has write access. Zero required approvals can be used initially to avoid a single-owner deadlock. Private personal repositories require an eligible GitHub plan for enforced branch protection/rulesets; if unavailable, this policy remains a team convention and is not technical enforcement. Keep the repository private and do not purchase a plan automatically.

References: [protected branches](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches), [rulesets](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets).
