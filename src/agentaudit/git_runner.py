#reads an immutable git tree without checking it out or applying export attributes
import hashlib
import os
import subprocess
import tempfile
import unicodedata
from contextlib import contextmanager
from pathlib import Path, PurePosixPath

MAX_SNAPSHOT_BYTES = 20_000_000
MAX_SNAPSHOT_FILES = 1000


def git_read(repo, *args, data=None):
    env = {key: os.environ[key] for key in ("PATH", "HOME", "TMPDIR", "SYSTEMROOT") if key in os.environ}
    env.update(GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0", GIT_NO_LAZY_FETCH="1",
               GIT_NO_REPLACE_OBJECTS="1")
    try:
        result = subprocess.run(
            ["git", "-c", "core.fsmonitor=false", "-C", str(repo), *args],
            input=data, capture_output=True, timeout=60, env=env)
    except (OSError, subprocess.TimeoutExpired) as problem:
        raise ValueError(f"Git could not read the revision: {problem}") from problem
    if result.returncode:
        raise ValueError("Git could not read the revision: " + result.stderr.decode("utf-8", "replace").strip())
    return result.stdout


def resolve_commit(repo, revision):
    return git_read(repo, "rev-parse", "--verify", "--end-of-options", f"{revision}^{{commit}}").decode().strip()


def tree_files(repo, commit):
    records = git_read(repo, "ls-tree", "-rlz", "--full-tree", commit).split(b"\0")
    entries, seen, total = [], set(), 0
    for record in filter(None, records):
        header, raw_name = record.split(b"\t", 1)
        mode, kind, oid, size = header.split()
        if kind != b"blob" or mode not in (b"100644", b"100755"):
            raise ValueError("snapshot contains an unsupported symlink or submodule")
        name = raw_name.decode("utf-8")
        parts = name.split("/")
        if PurePosixPath(name).is_absolute() or any(part in ("", ".", "..") or part.casefold() == ".git" for part in parts):
            raise ValueError("snapshot contains an unsafe filename")
        key = unicodedata.normalize("NFD", name).casefold()
        if key in seen:
            raise ValueError("snapshot has ambiguous filenames on case-insensitive filesystems")
        seen.add(key)
        total += int(size)
        entries.append({"name": name, "oid": oid, "size": int(size), "executable": mode == b"100755"})
        if len(entries) > MAX_SNAPSHOT_FILES or total > MAX_SNAPSHOT_BYTES:
            raise ValueError("snapshot is too large to review")
    return entries


def changes_between(repo, base, head):
    if base is None:
        return []
    fields = git_read(repo, "diff", "--no-ext-diff", "--no-textconv", "--no-renames",
                      "--name-status", "-z", base, head, "--").split(b"\0")
    fields = fields[:-1] if fields and not fields[-1] else fields
    return [{"status": fields[i].decode(), "file": fields[i + 1].decode("utf-8")}
            for i in range(0, len(fields), 2)]


def select_files(entries, changes, base, requested):
    python_files = {entry["name"] for entry in entries if Path(entry["name"]).suffix in (".py", ".pyw")}
    eligible = python_files if base is None else {
        change["file"] for change in changes if change["status"] != "D" and change["file"] in python_files}
    selected = list(dict.fromkeys(requested)) if requested else sorted(eligible)
    if not selected or any(name not in eligible for name in selected):
        raise ValueError("select existing Python files in the commit's review scope; no changed Python files may be available")
    return selected, sorted(eligible - set(selected))


def materialize(repo, entries, folder):
    data = b"".join(entry["oid"] + b"\n" for entry in entries)
    contents = git_read(repo, "cat-file", "--batch", data=data)
    offset, hashes = 0, {}
    for entry in entries:
        boundary = contents.find(b"\n", offset)
        header = contents[offset:boundary].split()
        expected = [entry["oid"], b"blob", str(entry["size"]).encode()]
        if boundary < 0 or header != expected:
            raise ValueError("Git returned an incomplete snapshot")
        start, end = boundary + 1, boundary + 1 + entry["size"]
        if contents[end:end + 1] != b"\n":
            raise ValueError("Git returned an incomplete snapshot")
        blob = contents[start:end]
        target = folder / entry["name"]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(blob)
        target.chmod(0o755 if entry["executable"] else 0o644)
        hashes[entry["name"]] = hashlib.sha256(blob).hexdigest()
        offset = end + 1
    if offset != len(contents):
        raise ValueError("Git returned unexpected snapshot data")
    return hashes


@contextmanager
def revision_snapshot(repository, commit, base=None, files=()):
    repo = Path(repository).resolve()
    root = Path(git_read(repo, "rev-parse", "--show-toplevel").decode().strip()).resolve()
    if root != repo:
        raise ValueError("commit reviews must start at the repository root")
    head = resolve_commit(repo, commit)
    base_commit = resolve_commit(repo, base) if base is not None else None
    entries = tree_files(repo, head)
    changes = changes_between(repo, base_commit, head)
    selected, unreviewed = select_files(entries, changes, base_commit, files)
    with tempfile.TemporaryDirectory(prefix="agentaudit-revision-") as temp:
        folder = Path(temp)
        hashes = materialize(repo, entries, folder)
        revision = {
            "repository": str(repo), "commit": head, "base_commit": base_commit,
            "changes": changes, "selected_files": selected, "unreviewed_python_files": unreviewed,
            "deleted_python_files": [c["file"] for c in changes
                                     if c["status"] == "D" and Path(c["file"]).suffix in (".py", ".pyw")],
            "input_sha256": {name: hashes[name] for name in selected},
            "snapshot_sha256": hashes,
        }
        yield {"root": str(folder), "files": selected, "revision": revision}
