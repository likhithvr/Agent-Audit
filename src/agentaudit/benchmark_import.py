#imports independently labeled fixtures without executing code or changing labels
import argparse
import ast
import csv
import hashlib
import io
import json
import shutil
from collections import defaultdict
from pathlib import Path, PurePosixPath
from typing import Literal

from pydantic import BaseModel, ConfigDict, StrictInt, model_validator

from agentaudit.findings import Text
from agentaudit.scanner_comparison import Label, LabelFile, no_repeated_keys
from agentaudit.security_reviewer import SEMGREP_CATEGORIES

ISSUE_CATEGORIES = {
    "SQL injection": "sql-injection",
    "Shell injection via subprocess": "command-injection",
    "Shell injection via os.system": "command-injection",
    "Code evaluation": "code-injection",
    "Dynamic code execution": "code-injection",
    "Untrusted deserialization": "unsafe-deserialization",
    "Unsafe YAML loader": "unsafe-deserialization",
    "Hard-coded credential": "hardcoded-credential",
    "Weak cryptographic hash": "weak-cryptography",
    "Predictable temporary filename": "insecure-tempfile",
}


class TruthRow(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    pair: Text
    file: Text
    label: Literal["vulnerable", "safe"]
    issue_type: Text
    bug_line: StrictInt | Literal[""]
    bandit_rule_to_investigate: str
    why_vulnerable: str

    @model_validator(mode="after")
    def check_label(self):
        parts = self.file.split("/")
        if (PurePosixPath(self.file).is_absolute() or parts[0] != "cases"
                or any(part in ("", ".", "..") for part in parts)
                or not self.file.endswith(".py")):
            raise ValueError("case files must be .py paths inside cases/")
        if self.issue_type not in ISSUE_CATEGORIES:
            raise ValueError(f"unsupported issue type: {self.issue_type}")
        if self.label == "vulnerable" and (
            self.bug_line == "" or self.bug_line < 1 or not self.why_vulnerable.strip()
        ):
            raise ValueError("a vulnerable case needs a positive bug line and explanation")
        if self.label == "safe" and self.bug_line != "":
            raise ValueError("a safe comparator must have an empty bug line")
        return self


def validate_rows(values):
    if not isinstance(values, list) or not values:
        raise ValueError("ground truth must be a nonempty list")
    rows = [TruthRow.model_validate(value) for value in values]
    if len({row.file for row in rows}) != len(rows):
        raise ValueError("duplicate file in ground truth")
    pairs = defaultdict(list)
    for row in rows:
        pairs[row.pair].append(row)
    for name, pair in pairs.items():
        if len(pair) != 2 or {row.label for row in pair} != {"safe", "vulnerable"} or len({row.issue_type for row in pair}) != 1:
            raise ValueError(f"pair {name} needs one vulnerable case and one matching safe comparator")
    return sorted(rows, key=lambda row: row.file)


def read_truth(root):
    content = {name: (root / name).read_bytes() for name in ("ground_truth.json", "ground_truth.csv")}
    json_rows = validate_rows(json.loads(content["ground_truth.json"].decode("utf-8-sig"),
                                         object_pairs_hook=no_repeated_keys))
    reader = csv.DictReader(io.StringIO(content["ground_truth.csv"].decode("utf-8-sig")))
    if set(reader.fieldnames or ()) != set(TruthRow.model_fields):
        raise ValueError("CSV ground truth has missing or extra columns")
    values = []
    for value in reader:
        value["bug_line"] = int(value["bug_line"]) if value.get("bug_line") else ""
        values.append(value)
    csv_rows = validate_rows(values)
    if json_rows != csv_rows:
        raise ValueError("CSV and JSON ground truth disagree")
    if (root / "README.md").is_file():
        content["README.md"] = (root / "README.md").read_bytes()
    return json_rows, content


def read_sources(root, rows):
    present = {path.relative_to(root).as_posix() for path in (root / "cases").rglob("*.py")}
    if present != {row.file for row in rows}:
        raise ValueError("case files and ground-truth entries do not match")
    if len(rows) > 1000:
        raise ValueError("benchmark has too many files")
    sources, total = {}, 0
    for row in rows:
        path = root / row.file
        if path.is_symlink() or not path.resolve().is_relative_to(root):
            raise ValueError("case files must not point outside the dataset")
        total += path.stat().st_size
        if total > 20_000_000:
            raise ValueError("benchmark is too large")
        code = path.read_bytes()
        ast.parse(code, filename=row.file)
        lines = len(code.rstrip(b"\n").split(b"\n"))
        if row.bug_line != "" and row.bug_line > lines:
            raise ValueError(f"{row.file}: bug line is beyond the end of the file")
        sources[row.file] = code
    return sources


def prepare_benchmark(source, destination, *, source_revision=None):
    root = Path(source).resolve()
    requested = Path(destination)
    if requested.exists() or requested.is_symlink():
        raise ValueError("output already exists; choose a new benchmark directory")
    output = requested.resolve()
    if output.is_relative_to(root):
        raise ValueError("save the imported benchmark outside the original dataset")
    try:
        rows, original = read_truth(root)
        sources = read_sources(root, rows)
    except (OSError, UnicodeError, SyntaxError, ValueError) as problem:
        raise ValueError(f"benchmark cannot be imported: {problem}") from problem

    labels = {row.file: [Label(id=f"pair-{row.pair}", category=ISSUE_CATEGORIES[row.issue_type],
                               start=row.bug_line, end=row.bug_line, note=row.why_vulnerable)]
              if row.label == "vulnerable" else [] for row in rows}
    categories = {ISSUE_CATEGORIES[row.issue_type] for row in rows}
    provenance = {
        "format_version": 1, "source_revision": source_revision,
        "source_directory": str(root), "file_count": len(rows), "pair_count": len(rows) // 2,
        "defect_count": sum(row.label == "vulnerable" for row in rows),
        "category_mapping": ISSUE_CATEGORIES,
        "semgrep_unimplemented_categories": sorted(categories - set(SEMGREP_CATEGORIES.values())),
        "source_sha256": {name: hashlib.sha256(data).hexdigest() for name, data in {**original, **sources}.items()},
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.mkdir()
    try:
        for name, code in sources.items():
            target = output / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(code)
        for folder in {Path(name).parent for name in sources}:
            (output / folder / "SYNTHETIC").write_text("Synthetic review fixtures; unsafe to execute.\n")
        (output / "labels.json").write_text(LabelFile(files=labels).model_dump_json(indent=2))
        (output / "benchmark_provenance.json").write_text(json.dumps(provenance, indent=2))
    except Exception:
        shutil.rmtree(output)
        raise
    return provenance


def main(argv=None):
    parser = argparse.ArgumentParser(description="Import paired security fixtures without executing them.")
    parser.add_argument("source", help="folder containing cases/ and ground_truth.json/csv")
    parser.add_argument("destination", help="new output directory")
    parser.add_argument("--revision", help="dataset revision to record; file hashes are also preserved")
    args = parser.parse_args(argv)
    try:
        provenance = prepare_benchmark(args.source, args.destination, source_revision=args.revision)
    except (OSError, ValueError) as problem:
        parser.error(str(problem))
    print(f"Imported {provenance['file_count']} files, {provenance['defect_count']} labeled defects.")
    print("No case code was executed. Scanner rules were not changed.")


if __name__ == "__main__":
    main()
