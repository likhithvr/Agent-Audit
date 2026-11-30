import csv
import hashlib
import json
from pathlib import Path

import pytest

from agentaudit.benchmark_import import prepare_benchmark
from agentaudit.scanner_comparison import load_cases

FIELDS = ("pair", "file", "label", "issue_type", "bug_line", "bandit_rule_to_investigate", "why_vulnerable")


def save_truth(root, rows):
    (root / "ground_truth.json").write_text(json.dumps(rows))
    with (root / "ground_truth.csv").open("w", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)


@pytest.fixture
def dataset(tmp_path):
    root = tmp_path / "source"
    (root / "cases").mkdir(parents=True)
    (root / "cases" / "a.py").write_text("def run(text):\n    return eval(text)\n")
    (root / "cases" / "b.py").write_text("def run(text):\n    return int(text)\n")
    rows = [dict(zip(FIELDS, values)) for values in (
        ("01", "cases/a.py", "vulnerable", "Code evaluation", 2, "B307", "Untrusted expression."),
        ("01", "cases/b.py", "safe", "Code evaluation", "", "", ""))]
    save_truth(root, rows)
    return root, rows


def test_import_preserves_source_bytes_and_records_provenance(dataset, tmp_path):
    root, _ = dataset
    before = {str(p): p.read_bytes() for p in root.rglob("*") if p.is_file()}
    output = tmp_path / "prepared"
    manifest = prepare_benchmark(root, output, source_revision="frozen-fixture")
    cases = load_cases(output)
    label, = cases["cases/a.py"]
    assert (label.id, label.category, label.start, label.end) == ("pair-01", "code-injection", 2, 2)
    assert cases["cases/b.py"] == []
    assert (output / "cases" / "SYNTHETIC").is_file()
    assert manifest["source_revision"] == "frozen-fixture"
    assert manifest["file_count"] == 2 and manifest["defect_count"] == 1
    for path, content in before.items():
        assert Path(path).read_bytes() == content
    for name in ("cases/a.py", "cases/b.py"):
        assert (output / name).read_bytes() == (root / name).read_bytes()
        assert manifest["source_sha256"][name] == hashlib.sha256((root / name).read_bytes()).hexdigest()


def test_csv_and_json_must_agree(dataset, tmp_path):
    root, rows = dataset
    rows[0]["bug_line"] = 1
    (root / "ground_truth.json").write_text(json.dumps(rows))
    with pytest.raises(ValueError, match="CSV|JSON"):
        prepare_benchmark(root, tmp_path / "prepared")


@pytest.mark.parametrize("change", ["duplicate", "unknown", "wrong-line", "two-safe", "traversal", "bool-line"])
def test_invalid_ground_truth_is_not_imported(dataset, tmp_path, change):
    root, rows = dataset
    if change == "duplicate":
        rows.append(dict(rows[0]))
    elif change == "unknown":
        rows[0]["issue_type"] = "not a supported issue"
    elif change == "wrong-line":
        rows[0]["bug_line"] = 99
    elif change == "two-safe":
        rows[0].update(label="safe", bug_line="")
    elif change == "traversal":
        rows[0]["file"] = "cases/../../outside.py"
    else:
        rows[0]["bug_line"] = True
    save_truth(root, rows)
    output = tmp_path / "prepared"
    with pytest.raises(ValueError):
        prepare_benchmark(root, output)
    assert not output.exists()


def test_unlabeled_source_file_is_rejected(dataset, tmp_path):
    root, _ = dataset
    (root / "cases" / "extra.py").write_text("pass\n")
    with pytest.raises(ValueError, match="files|entry"):
        prepare_benchmark(root, tmp_path / "prepared")


def test_existing_output_is_not_modified(dataset, tmp_path):
    output = tmp_path / "prepared"
    output.mkdir()
    (output / "keep.txt").write_text("keep")
    with pytest.raises(ValueError):
        prepare_benchmark(dataset[0], output)
    assert (output / "keep.txt").read_text() == "keep"


def test_case_files_are_never_executed(dataset, tmp_path):
    root, _ = dataset
    (root / "cases" / "a.py").write_text('# syntax only\nraise AssertionError("must not execute")\n')
    prepare_benchmark(root, tmp_path / "prepared")


def test_candidate_tool_rule_does_not_define_the_label(dataset, tmp_path):
    root, rows = dataset
    rows[0]["bandit_rule_to_investigate"] = "not-used-for-scoring"
    save_truth(root, rows)
    prepare_benchmark(root, tmp_path / "prepared")
    assert load_cases(tmp_path / "prepared")["cases/a.py"][0].category == "code-injection"


def test_file_symlink_outside_dataset_is_rejected(dataset, tmp_path):
    root, _ = dataset
    source = root / "cases" / "a.py"
    source.unlink()
    outside = tmp_path / "private.py"
    outside.write_text("private = True\n")
    source.symlink_to(outside)
    with pytest.raises(ValueError):
        prepare_benchmark(root, tmp_path / "prepared")


def test_invalid_python_is_rejected_without_execution(dataset, tmp_path):
    root, _ = dataset
    (root / "cases" / "a.py").write_text("def broken(:\n    pass\n")
    with pytest.raises(ValueError):
        prepare_benchmark(root, tmp_path / "prepared")


def test_output_cannot_be_created_inside_frozen_source(dataset):
    root, _ = dataset
    with pytest.raises(ValueError):
        prepare_benchmark(root, root / "imported")
    assert not (root / "imported").exists()
