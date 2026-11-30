import subprocess
from pathlib import Path

import pytest

from agentaudit.git_runner import revision_snapshot


def git(repo, *args):
    result = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


@pytest.fixture
def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    git(root, "init", "-q")
    git(root, "config", "user.name", "Test")
    git(root, "config", "user.email", "test@example.invalid")
    git(root, "config", "commit.gpgsign", "false")
    git(root, "config", "core.hooksPath", "/dev/null")
    (root / "bank.py").write_text("balance = 10\n")
    (root / "old.py").write_text("old = True\n")
    (root / "SYNTHETIC").write_text("Made up for tests.\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "base")
    base = git(root, "rev-parse", "HEAD")
    (root / "bank.py").write_text("balance = 20\n")
    (root / "old.py").unlink()
    (root / "notes.txt").write_text("A note\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "change")
    return root, base, git(root, "rev-parse", "HEAD")


def test_snapshot_uses_commit_and_leaves_dirty_worktree_alone(repo):
    root, base, head = repo
    (root / "bank.py").write_text("uncommitted = 999\n")
    with revision_snapshot(root, head, base) as snapshot:
        folder = Path(snapshot["root"])
        assert (folder / "bank.py").read_text() == "balance = 20\n"
        assert snapshot["files"] == ["bank.py"]
        assert snapshot["revision"]["commit"] == head
        assert snapshot["revision"]["base_commit"] == base
        assert snapshot["revision"]["deleted_python_files"] == ["old.py"]
        assert len(snapshot["revision"]["input_sha256"]["bank.py"]) == 64
        assert not (folder / ".git").exists()
    assert not folder.exists()
    assert (root / "bank.py").read_text() == "uncommitted = 999\n"
    assert git(root, "rev-parse", "HEAD") == head


def test_snapshot_does_not_honor_export_ignore_or_export_substitution(repo):
    root, _, _ = repo
    (root / ".gitattributes").write_text("bank.py export-ignore\nnotes.txt export-subst\n")
    (root / "notes.txt").write_text("$Format:%H$\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "attributes")
    with revision_snapshot(root, "HEAD") as snapshot:
        folder = Path(snapshot["root"])
        assert (folder / "bank.py").read_text() == "balance = 20\n"
        assert (folder / "notes.txt").read_text() == "$Format:%H$\n"


@pytest.mark.parametrize("revision", ["does-not-exist", "--help"])
def test_invalid_revisions_are_rejected(repo, revision):
    with pytest.raises(ValueError):
        with revision_snapshot(repo[0], revision):
            pytest.fail("invalid revision was accepted")


def test_symlink_is_not_materialized(repo):
    root, _, _ = repo
    (root / "link.py").symlink_to("/etc/passwd")
    git(root, "add", "link.py")
    git(root, "commit", "-qm", "symlink")
    with pytest.raises(ValueError, match="symlink|unsupported"):
        with revision_snapshot(root, "HEAD"):
            pytest.fail("symlink was accepted")


def test_selecting_unchanged_or_external_files_is_rejected(repo):
    root, base, head = repo
    for files in (["../outside.py"], ["missing.py"], ["notes.txt"]):
        with pytest.raises(ValueError):
            with revision_snapshot(root, head, base, files):
                pytest.fail("invalid selection accepted")


def test_size_limit_is_checked_before_materializing(repo, monkeypatch):
    from agentaudit import git_runner

    monkeypatch.setattr(git_runner, "MAX_SNAPSHOT_BYTES", 1)
    with pytest.raises(ValueError, match="large"):
        with revision_snapshot(repo[0], "HEAD"):
            pytest.fail("oversized snapshot accepted")


def test_no_python_change_is_not_a_clean_review(repo):
    root, _, head = repo
    with pytest.raises(ValueError, match="Python"):
        with revision_snapshot(root, head, head):
            pytest.fail("empty change accepted")


def test_local_replace_refs_cannot_change_the_reviewed_commit(repo):
    root, _, head = repo
    (root / "bank.py").write_text("replacement = 999\n")
    git(root, "add", ".")
    git(root, "commit", "-qm", "replacement")
    replacement = git(root, "rev-parse", "HEAD")
    git(root, "replace", head, replacement)
    assert "replacement" in git(root, "show", f"{head}:bank.py")
    with revision_snapshot(root, head) as snapshot:
        assert (Path(snapshot["root"]) / "bank.py").read_text() == "balance = 20\n"
