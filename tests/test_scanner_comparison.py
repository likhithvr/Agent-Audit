import json

import pytest

from agentaudit import scanner_comparison
from agentaudit.findings import Finding, ReviewResult
from agentaudit.scanner_comparison import (
    CATEGORIES, Label, compare, load_cases, main, match, metrics, group_false_alarms, table)
from agentaudit.security_reviewer import BANDIT_CATEGORIES, SEMGREP_CATEGORIES

# the query is built on line 2 and run on line 3, so each tool reports a different line
UNSAFE_CODE = (
    "def find(cursor, account_id):\n"
    '    query = f"SELECT balance FROM accounts WHERE id = {account_id}"\n'
    "    cursor.execute(query)\n"
)
SAFE_CODE = (
    "def find(cursor, account_id):\n"
    '    cursor.execute("SELECT balance FROM accounts WHERE id = ?", (account_id,))\n'
)
SQL_LABEL = {"id": "lookup-sql", "category": "sql-injection", "start": 2, "end": 3}


def make_cases(tmp_path, labels, files=None):
    folder = tmp_path / "cases"
    folder.mkdir()
    for name, code in (files or {"unsafe.py": UNSAFE_CODE, "safe.py": SAFE_CODE}).items():
        (folder / name).write_text(code, encoding="utf-8")
    text = labels if isinstance(labels, str) else json.dumps({"files": labels})
    (folder / "labels.json").write_text(text, encoding="utf-8")
    return folder


def good_labels():
    return {"unsafe.py": [SQL_LABEL], "safe.py": []}


def label(name, line, end=None, category="sql-injection"):
    return Label(id=name, category=category, start=line, end=end or line)


def report(line, tool="bandit", category="sql-injection", end_line=None):
    return Finding(
        reviewer="security", tool=tool, rule_id="rule", severity="low", message="problem",
        file="payments.py", category=category, line=line, end_line=end_line)


# labeled files

def test_labels_are_loaded_for_every_file(tmp_path):
    cases = load_cases(make_cases(tmp_path, good_labels()))

    assert sorted(cases) == ["safe.py", "unsafe.py"]
    assert cases["safe.py"] == []
    assert [item.id for item in cases["unsafe.py"]] == ["lookup-sql"]


def test_label_categories_are_the_ones_the_scanners_use():
    assert set(CATEGORIES) == set(BANDIT_CATEGORIES.values()) | set(SEMGREP_CATEGORIES.values())


@pytest.mark.parametrize("labels, message", [
    #a file without an entry must not be treated as safe by accident
    ({"unsafe.py": [SQL_LABEL]}, "safe.py"),
    ({**good_labels(), "missing.py": []}, "missing.py"),
    ({"unsafe.py": [{**SQL_LABEL, "category": "sqli"}], "safe.py": []}, "category"),
    ({"unsafe.py": [{**SQL_LABEL, "end": 99}], "safe.py": []}, "lookup-sql"),
    ({"unsafe.py": [{**SQL_LABEL, "start": 3, "end": 2}], "safe.py": []}, "end"),
    ({"unsafe.py": [{**SQL_LABEL, "lines": 2}], "safe.py": []}, "lines"),
    ({"unsafe.py": [SQL_LABEL, SQL_LABEL], "safe.py": []}, "lookup-sql"),
    ('{"files": {"unsafe.py": [], "unsafe.py": [], "safe.py": []}}', "more than once"),
    ("not json", "labels.json"),
])
def test_mistakes_in_the_labels_stop_the_comparison(tmp_path, labels, message):
    folder = make_cases(tmp_path, labels)

    with pytest.raises(ValueError, match=message):
        load_cases(folder)


def test_a_folder_without_labels_or_files_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="labels.json"):
        load_cases(tmp_path)

    (tmp_path / "labels.json").write_text('{"files": {}}', encoding="utf-8")
    with pytest.raises(ValueError, match="no files"):
        load_cases(tmp_path)


# scoring rules

@pytest.mark.parametrize("line, found", [(1, False), (2, True), (3, True), (4, True), (5, True), (6, False)])
def test_a_report_counts_on_the_labeled_lines_or_one_line_away(line, found):
    detected, unmatched = match([label("a", 3, 4)], [report(line)])

    assert detected == ({"a"} if found else set())
    assert len(unmatched) == (0 if found else 1)


def test_a_report_with_another_category_does_not_count():
    detected, unmatched = match([label("a", 3)], [report(3, category="command-injection")])

    assert detected == set()
    assert len(unmatched) == 1


def test_one_report_cannot_detect_two_defects():
    detected, _ = match([label("a", 3), label("b", 5)], [report(4)])

    assert detected == {"a"}


def test_each_nearby_report_can_detect_its_own_defect():
    detected, _ = match([label("a", 3), label("b", 4)], [report(4), report(3)])
    assert detected == {"a", "b"}

    #the report between two defects goes to the one that has no report yet
    detected, _ = match([label("a", 3), label("b", 5)], [report(3), report(4)])
    assert detected == {"a", "b"}


def test_a_report_equally_close_to_two_defects_leaves_one_for_the_other_report():
    #the first report covers both defects, and the second is only near the first
    detected, _ = match([label("a", 3), label("b", 6)], [report(3, end_line=6), report(4)])

    assert detected == {"a", "b"}


def test_a_report_only_counts_for_its_closest_defect():
    #line 5 is a direct hit on b, so it is not moved to a to make room for line 6
    detected, unmatched = match([label("a", 4), label("b", 5)], [report(5), report(6)])

    assert (detected, unmatched) == ({"b"}, [])


def test_notes_without_a_category_are_not_scored():
    detected, unmatched = match([label("a", 1)], [report(1, category=None)])

    assert (detected, unmatched) == (set(), [])


def test_both_tools_on_the_same_safe_code_are_one_false_alarm():
    groups = group_false_alarms([report(2, "bandit"), report(3, "semgrep")])

    assert len(groups) == 1
    assert {finding.tool for finding in groups[0]} == {"bandit", "semgrep"}


@pytest.mark.parametrize("reports", [
    #one tool flagging two separate places is two false alarms
    [report(2), report(3)],
    [report(2, "bandit"), report(3, "semgrep"), report(4, "bandit")],
    [report(2, "bandit"), report(4, "semgrep")],
    [report(2, "bandit"), report(2, "semgrep", category="code-injection")],
])
def test_separate_false_alarms_stay_separate(reports):
    assert len(group_false_alarms(reports)) == 2


def test_two_checks_of_one_tool_on_one_line_are_one_false_alarm():
    assert len(group_false_alarms([report(2), report(2)])) == 1


def test_metrics():
    result = metrics(3, 1, 2)

    assert result["precision"] == 0.75
    assert result["recall"] == 0.6
    assert result["f1"] == pytest.approx(2 * 0.75 * 0.6 / 1.35)


@pytest.mark.parametrize("counts, expected", [
    ((0, 0, 2), (None, 0.0, 0.0)),
    ((0, 2, 0), (0.0, None, 0.0)),
    ((0, 1, 1), (0.0, 0.0, 0.0)),
    ((0, 0, 0), (None, None, None)),
])
def test_a_measure_with_nothing_to_divide_by_is_not_applicable(counts, expected):
    result = metrics(*counts)

    assert (result["precision"], result["recall"], result["f1"]) == expected


# the whole comparison

def test_comparison_runs_the_real_scanners(tmp_path):
    result = compare(make_cases(tmp_path, good_labels()), runs=1)

    for mode in ("Bandit only", "Semgrep only", "Both tools"):
        scores = result["modes"][mode]
        assert (scores["true_positives"], scores["false_positives"], scores["false_negatives"]) == (1, 0, 0)
        assert scores["seconds"] > 0
    assert result["overlap"] == {
        "both": ["lookup-sql"], "bandit_only": [], "semgrep_only": [], "neither": []}
    assert result["modes"]["Both tools"]["seconds"] >= result["modes"]["Semgrep only"]["seconds"]
    assert result["files"] == {"scored": ["safe.py", "unsafe.py"], "failed": [], "changed_between_runs": []}


@pytest.mark.parametrize("decorator", ["", "@audited\n"])
def test_a_report_about_a_default_value_does_not_cover_the_function_body(tmp_path, decorator):
    #both tools report these lines as the whole function
    code = decorator + (
        'def connect(user, password="made-up-value"):\n'
        "    total = 0\n"
        "    for item in user:\n"
        "        total = total + 1\n"
        "    return total\n"
    )
    line = 4 if decorator else 3
    other = {"id": "other", "category": "hardcoded-credential", "start": line, "end": line}

    result = compare(make_cases(tmp_path, {"login.py": [other]}, {"login.py": code}), runs=1)

    for mode in ("Bandit only", "Semgrep only", "Both tools"):
        scores = result["modes"][mode]
        assert (scores["true_positives"], scores["false_positives"]) == (0, 1)


def test_a_default_value_is_found_anywhere_in_a_long_signature(tmp_path):
    code = (
        "def connect(\n"
        "    user,\n"
        '    password="made-up-value",\n'
        "):\n"
        "    return user\n"
    )
    default = {"id": "default", "category": "hardcoded-credential", "start": 3, "end": 3}

    result = compare(make_cases(tmp_path, {"login.py": [default]}, {"login.py": code}), runs=1)

    assert result["overlap"]["both"] == ["default"]


def test_results_record_what_was_measured(tmp_path):
    folder = make_cases(tmp_path, good_labels())

    result = compare(folder, runs=1)

    environment = result["environment"]
    assert environment["tools"] == {"bandit": "1.9.4", "semgrep": "1.185.0"}
    assert environment["python"] and environment["platform"] and environment["started"]
    #fingerprints show whether the files, labels or rules changed afterwards
    assert {"labels.json", "safe.py", "unsafe.py", "security.yml"} <= set(environment["sha256"])
    assert "source/scanner_comparison.py" in environment["sha256"]
    assert "source/security_reviewer.py" in environment["sha256"]
    assert all(len(value) == 64 for value in environment["sha256"].values())
    assert result["runs"] == 1
    assert result["line_slack"] == 1
    saved = [item for item in result["results"] if item["file"] == "unsafe.py"]
    assert [item["tool"] for item in saved] == ["bandit", "semgrep"]
    assert saved[0]["findings"][0]["raw"]


def fake_review(behaviour):
    """a stand-in for both scanners. behaviour(file name, tool, call number) gives
    a list of reported lines, or an error message"""
    calls = {}

    def review(target):
        name = target.rsplit("/", 1)[-1]
        calls[name] = calls.get(name, 0) + 1
        results = []
        for tool in ("bandit", "semgrep"):
            outcome = behaviour(name, tool, calls[name])
            failed = isinstance(outcome, str)
            results.append(ReviewResult(
                reviewer="security", tool=tool, file=target,
                status="failed" if failed else "completed",
                error=outcome if failed else None,
                findings=[] if failed else [report(line, tool) for line in outcome],
                elapsed_seconds=1.0 if tool == "bandit" else 2.0))
        return results

    return review


def test_overlap_and_false_alarms_are_counted_per_mode(tmp_path, monkeypatch):
    def behaviour(name, tool, call):
        if name == "safe.py":
            return [2] if tool == "bandit" else []
        return [] if tool == "bandit" else [3]

    monkeypatch.setattr(scanner_comparison, "review_security", fake_review(behaviour))

    result = compare(make_cases(tmp_path, good_labels()), runs=1)

    counts = {
        mode: (s["true_positives"], s["false_positives"], s["false_negatives"])
        for mode, s in result["modes"].items()}
    assert counts == {"Bandit only": (0, 1, 1), "Semgrep only": (1, 0, 0), "Both tools": (1, 1, 0)}
    assert result["overlap"]["semgrep_only"] == ["lookup-sql"]
    assert result["modes"]["Bandit only"]["missed"] == ["lookup-sql"]
    assert result["modes"]["Both tools"]["false_alarms"] == [
        {"file": "safe.py", "category": "sql-injection", "line": 2, "tools": ["bandit"]}]


def test_a_file_one_tool_fails_on_is_left_out_of_every_mode(tmp_path, monkeypatch):
    def behaviour(name, tool, call):
        if name == "unsafe.py" and tool == "bandit":
            return "RuntimeError: Bandit scan timed out"
        return [2]

    monkeypatch.setattr(scanner_comparison, "review_security", fake_review(behaviour))

    result = compare(make_cases(tmp_path, good_labels()), runs=1)

    assert result["files"]["scored"] == ["safe.py"]
    assert result["files"]["failed"] == [
        {"file": "unsafe.py", "tool": "bandit", "error": "RuntimeError: Bandit scan timed out"}]
    for scores in result["modes"].values():
        #the skipped defect is neither found nor missed
        assert (scores["true_positives"], scores["false_negatives"]) == (0, 0)
    assert result["modes"]["Bandit only"]["failed_files"] == 1
    assert result["modes"]["Semgrep only"]["failed_files"] == 0
    assert result["modes"]["Both tools"]["failed_files"] == 1


def test_a_failure_in_a_later_run_is_not_hidden(tmp_path, monkeypatch):
    def behaviour(name, tool, call):
        if name == "unsafe.py" and tool == "semgrep" and call == 2:
            return "RuntimeError: Semgrep timed out"
        return []

    monkeypatch.setattr(scanner_comparison, "review_security", fake_review(behaviour))

    result = compare(make_cases(tmp_path, good_labels()), runs=3)

    assert result["files"]["scored"] == ["safe.py"]
    assert result["files"]["failed"][0]["tool"] == "semgrep"


def test_results_that_change_between_runs_are_reported(tmp_path, monkeypatch):
    def behaviour(name, tool, call):
        return [2] if name == "unsafe.py" and call == 2 else []

    monkeypatch.setattr(scanner_comparison, "review_security", fake_review(behaviour))

    result = compare(make_cases(tmp_path, good_labels()), runs=2)

    assert result["files"]["changed_between_runs"] == ["unsafe.py"]


def test_runtime_is_the_middle_value_of_the_runs(tmp_path, monkeypatch):
    seconds = {1: 1.0, 2: 9.0, 3: 2.0}
    review = fake_review(lambda name, tool, call: [])
    calls = {}

    def timed_review(target):
        calls[target] = calls.get(target, 0) + 1
        return [
            ReviewResult(**{**dict(result), "elapsed_seconds": seconds[calls[target]]})
            for result in review(target)]

    monkeypatch.setattr(scanner_comparison, "review_security", timed_review)

    result = compare(make_cases(tmp_path, good_labels()), runs=3)

    #two files each run, so the middle run takes 2 + 2 seconds
    assert result["modes"]["Bandit only"]["seconds"] == 4.0


def test_table_has_a_column_for_each_mode(tmp_path, monkeypatch):
    monkeypatch.setattr(
        scanner_comparison, "review_security", fake_review(lambda name, tool, call: []))

    text = table(compare(make_cases(tmp_path, good_labels()), runs=1))

    assert "| Measure | Bandit only | Semgrep only | Both tools |" in text
    assert "| False negatives | 1 | 1 | 1 |" in text
    assert "| Precision | n/a | n/a | n/a |" in text
    assert "| Recall | 0.00 | 0.00 | 0.00 |" in text
    assert "lookup-sql" in text


# command line

def test_command_prints_the_table_and_saves_the_results(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(
        scanner_comparison, "review_security", fake_review(lambda name, tool, call: []))
    output = tmp_path / "reports" / "comparison.json"

    main([str(make_cases(tmp_path, good_labels())), "--runs", "1", "--output", str(output)])

    assert "| Measure |" in capsys.readouterr().out
    assert json.loads(output.read_text(encoding="utf-8"))["runs"] == 1


@pytest.mark.parametrize("extra", [
    ["--runs", "0"],
    #writing here could replace the labels or a test file
    ["--output", "{folder}/labels.json"],
    ["--output", "{folder}/new.json"],
    ["--output", "{existing}"],
])
def test_command_refuses_unsafe_options(tmp_path, monkeypatch, extra):
    monkeypatch.setattr(
        scanner_comparison, "review_security", fake_review(lambda name, tool, call: []))
    folder = make_cases(tmp_path, good_labels())
    existing = tmp_path / "old.json"
    existing.write_text("old results", encoding="utf-8")
    labels_before = (folder / "labels.json").read_text(encoding="utf-8")

    with pytest.raises(SystemExit) as stopped:
        main([str(folder), *[value.format(folder=folder, existing=existing) for value in extra]])

    assert stopped.value.code == 2
    assert existing.read_text(encoding="utf-8") == "old results"
    assert (folder / "labels.json").read_text(encoding="utf-8") == labels_before


def test_command_fails_when_no_file_could_be_scanned(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(
        scanner_comparison, "review_security",
        fake_review(lambda name, tool, call: "RuntimeError: not installed"))

    with pytest.raises(SystemExit) as stopped:
        main([str(make_cases(tmp_path, good_labels())), "--runs", "1"])

    assert stopped.value.code == 1
    printed = capsys.readouterr()
    #zero seconds would look like a measurement
    assert "| Runtime in seconds (median) | n/a | n/a | n/a |" in printed.out
    assert "No file could be scored" in printed.err


def test_command_checks_the_output_place_before_scanning(tmp_path, monkeypatch):
    def no_scan(target):
        raise AssertionError("nothing should be scanned")

    monkeypatch.setattr(scanner_comparison, "review_security", no_scan)
    blocked = tmp_path / "notes.txt"
    blocked.write_text("a file, not a folder", encoding="utf-8")

    with pytest.raises(SystemExit) as stopped:
        main([str(make_cases(tmp_path, good_labels())), "--output", str(blocked / "results.json")])

    assert stopped.value.code == 2


def test_command_explains_a_labeling_mistake(tmp_path, capsys):
    folder = make_cases(tmp_path, {"unsafe.py": [SQL_LABEL]})

    with pytest.raises(SystemExit):
        main([str(folder)])

    assert "safe.py" in capsys.readouterr().err
