# Development workflow

## Branches

- main: stable project milestones.
- develop: integration branch.
- feat/<name>, fix/<name>, or chore/<name>: focused changes from develop.

Open pull requests into develop. Promote stable, reviewed milestones from develop to main. Avoid force-pushing shared branches.

## Local setup

~~~sh
git clone https://github.com/likhithvr/Agent-Audit.git
cd Agent-Audit
git switch develop
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pytest
~~~

Keep the virtual environment activated when running tests. The scanner wrappers call their tools by name, so the tools must be on PATH. pytest collects tests from tests/ only; files in examples/ are scan inputs and are never run.

## Making a change

1. Start from an up-to-date develop branch.
2. Create a focused topic branch.
3. Implement the change and add relevant tests.
4. Run the available checks and update affected documentation.
5. Open a pull request describing the change and verification.
6. Merge after review.

## Project conventions

Keep scanner integration, reviewer logic, orchestration, and reporting in separate modules as they are introduced. Preserve both Bandit and Semgrep in the security design. Use synthetic examples, keep secrets out of Git, and report scanner errors explicitly. Add automated checks once the initial development commands are established.
