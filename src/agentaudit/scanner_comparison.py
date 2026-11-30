#compares bandit alone, semgrep alone and both together on files that people labeled
import argparse
import ast
import hashlib
import importlib.metadata
import json
import platform
import statistics
import time
from datetime import datetime
from pathlib import Path
from typing import Literal, get_args

from pydantic import BaseModel, ConfigDict, Field, model_validator

from agentaudit.findings import Text
from agentaudit.security_reviewer import review_security
from agentaudit.semgrep_runner import RULES_DIR

Category = Literal[
    "command-injection", "code-injection", "sql-injection",
    "hardcoded-credential", "unsafe-deserialization",
    "weak-cryptography", "insecure-tempfile",
]
CATEGORIES = get_args(Category)

# a report counts when it is on the labeled lines or this close to them
LINE_SLACK = 1

TOOLS = ("bandit", "semgrep")
# "both" uses the same two scans, so it never gets extra rules or settings
MODES = {"Bandit only": ("bandit",), "Semgrep only": ("semgrep",), "Both tools": TOOLS}


class Label(BaseModel):
    #one real defect that a person marked in a test file
    model_config = ConfigDict(extra="forbid", frozen=True)

    id: Text
    category: Category
    start: int = Field(ge=1)
    end: int = Field(ge=1)
    note: str | None = None

    @model_validator(mode="after")
    def lines_are_in_order(self):
        if self.end < self.start:
            raise ValueError(f"label {self.id}: end cannot be before start")
        return self


class LabelFile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    files: dict[str, list[Label]]


def no_repeated_keys(pairs):
    #json would silently keep only the last of two entries with the same name
    keys = [key for key, _ in pairs]
    repeated = sorted({key for key in keys if keys.count(key) > 1})
    if repeated:
        raise ValueError(f"{', '.join(repeated)} appears more than once")
    return dict(pairs)


def load_cases(folder):
    #reads labels.json and checks that it matches the test files exactly
    folder = Path(folder)

    try:
        text = (folder / "labels.json").read_text(encoding="utf-8-sig")
        data = json.loads(text, object_pairs_hook=no_repeated_keys)
        cases = LabelFile.model_validate(data).files
    except (OSError, ValueError) as problem:
        raise ValueError(f"labels.json cannot be used: {problem}") from problem

    #a safe file needs an empty list, so no file is treated as safe by accident
    present = {path.relative_to(folder).as_posix() for path in folder.rglob("*.py")}
    unlabeled = sorted(present - set(cases))
    missing = sorted(set(cases) - present)
    if unlabeled:
        raise ValueError(f"files without an entry in labels.json: {', '.join(unlabeled)}")
    if missing:
        raise ValueError(f"labels.json names files that do not exist: {', '.join(missing)}")
    if not cases:
        raise ValueError("labels.json lists no files")

    ids = set()
    for name, labels in cases.items():
        lines = len((folder / name).read_bytes().rstrip(b"\n").split(b"\n"))
        for label in labels:
            if label.id in ids:
                raise ValueError(f"label id {label.id} is used more than once")
            ids.add(label.id)
            if label.end > lines:
                raise ValueError(f"label {label.id}: {name} has only {lines} lines")

    return cases


def signatures_only(findings, path):
    #both tools report an unsafe default value as covering the whole function. only
    #the lines before the body count, or it could match a defect further down.
    #parsing reads the code and never runs it
    functions = [
        node for node in ast.walk(ast.parse(path.read_bytes()))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
    trimmed = []

    for finding in findings:
        for node in functions:
            #a report may start at the def line or at a decorator above it
            first = min([node.lineno, *(item.lineno for item in node.decorator_list)])
            last = max(node.lineno, node.body[0].lineno - 1)
            if finding.line and first <= finding.line <= node.lineno and (finding.end_line or 0) > last:
                finding = finding.model_copy(update={"end_line": last})
                break
        trimmed.append(finding)

    return trimmed


def lines_of(finding):
    return finding.line, finding.end_line or finding.line


def gap(first, second):
    #distance between two line ranges, 0 when they share a line
    return max(second[0] - first[1], first[0] - second[1], 0)


def match(labels, findings):
    #for one tool and one file: which defects it detected, and which reports match none
    choices, unmatched = [], []

    for finding in findings:
        #notes such as "subprocess is imported" have no category and are not scored
        if not finding.category or not finding.line:
            continue

        distances = [
            (gap(lines_of(finding), (label.start, label.end)), label.id)
            for label in labels if label.category == finding.category]
        closest = min((distance for distance, _ in distances), default=None)

        if closest is None or closest > LINE_SLACK:
            unmatched.append(finding)
        else:
            #a report belongs to its closest defect, or to several equally close ones
            choices.append([name for distance, name in distances if distance == closest])

    return detected_defects(choices), unmatched


def detected_defects(choices):
    #gives each report one of its defects so that as many defects as possible are covered
    report_for = {}

    def place(report, tried):
        for name in choices[report]:
            if name not in tried:
                tried.add(name)
                #take a free defect, or move the report that holds it to another one
                if name not in report_for or place(report_for[name], tried):
                    report_for[name] = report
                    return True
        return False

    for report in range(len(choices)):
        place(report, set())

    return set(report_for)


def same_false_alarm(finding, group):
    if group[0].category != finding.category:
        return False

    distances = [(other.tool, gap(lines_of(finding), lines_of(other))) for other in group]

    #one tool flagging two separate places is two false alarms
    if any(tool == finding.tool and distance for tool, distance in distances):
        return False

    return any(distance <= LINE_SLACK for _, distance in distances)


def group_false_alarms(findings):
    #the same mistake reported by both tools is counted once
    groups = []

    for finding in sorted(findings, key=lambda f: (f.category, lines_of(f), f.tool)):
        for group in groups:
            if same_false_alarm(finding, group):
                group.append(finding)
                break
        else:
            groups.append([finding])

    return groups


def metrics(true_positives, false_positives, false_negatives):
    #None means there was nothing to divide by
    reported = true_positives + false_positives
    real = true_positives + false_negatives
    precision = true_positives / reported if reported else None
    recall = true_positives / real if real else None

    denominator = 2 * true_positives + false_positives + false_negatives
    f1 = 2 * true_positives / denominator if denominator else None

    return {"precision": precision, "recall": recall, "f1": f1}


def environment(folder, names):
    #what is needed to repeat a run, and to show that the inputs did not change
    inputs = {name: folder / name for name in ["labels.json", *names]}
    inputs.update({path.name: path for path in sorted(RULES_DIR.glob("*.yml"))})
    source = Path(__file__).resolve().parent
    inputs.update({f"source/{path.name}": path for path in source.glob("*.py")})
    inputs["requirements.txt"] = source.parents[1] / "requirements.txt"
    provenance = folder / "benchmark_provenance.json"
    if provenance.is_file():
        inputs[provenance.name] = provenance

    return {
        "started": datetime.now().astimezone().isoformat(timespec="seconds"),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "tools": {tool: importlib.metadata.version(tool) for tool in TOOLS},
        "sha256": {
            name: hashlib.sha256(path.read_bytes()).hexdigest() for name, path in inputs.items()},
        "benchmark_provenance": json.loads(provenance.read_text()) if provenance.is_file() else None,
    }


def run_scans(folder, names, runs):
    measured = []

    for _ in range(runs):
        one_run = {}
        for name in names:
            #the scanners run one after the other, so timing around both
            #measures the combined mode
            start = time.perf_counter()
            results = review_security(str(folder / name))
            seconds = time.perf_counter() - start
            one_run[name] = ({result.tool: result for result in results}, seconds)
        measured.append(one_run)

    return measured


def reported_lines(results):
    #what should be the same in every run
    return tuple(
        (tool, tuple(sorted((f.rule_id, f.line or 0, f.end_line or 0) for f in result.findings)))
        for tool, result in sorted(results.items()))


def median_seconds(measured, names, tools):
    #with no scored file there is nothing to time
    if not names:
        return None

    totals = []

    for one_run in measured:
        total = 0
        for name in names:
            results, both = one_run[name]
            total += both if len(tools) > 1 else results[tools[0]].elapsed_seconds
        totals.append(total)

    return statistics.median(totals)


def compare(folder, runs=3):
    folder = Path(folder)
    cases = load_cases(folder)
    names = sorted(cases)
    record = environment(folder, names)
    measured = run_scans(folder, names, runs)

    failures = {}
    for one_run in measured:
        for name in names:
            for tool, result in one_run[name][0].items():
                if result.status == "failed":
                    failures.setdefault((name, tool), result.error)

    #a file that either tool failed on is left out of every mode, so all three
    #are scored on the same files
    scored = [name for name in names if name not in {file for file, _ in failures}]
    changed = [
        name for name in scored
        if len({reported_lines(one_run[name][0]) for one_run in measured}) > 1]

    first = measured[0]
    labeled = {label.id for name in scored for label in cases[name]}
    modes, detected_by = {}, {}

    for mode, tools in MODES.items():
        detected, false_alarms, unscored = set(), [], 0

        for name in scored:
            unmatched = []
            for tool in tools:
                findings = signatures_only(first[name][0][tool].findings, folder / name)
                tool_found, tool_unmatched = match(cases[name], findings)
                detected |= tool_found
                unmatched += tool_unmatched
                unscored += sum(1 for finding in findings if not finding.category)

            for group in group_false_alarms(unmatched):
                false_alarms.append({
                    "file": name,
                    "category": group[0].category,
                    "line": min(finding.line for finding in group),
                    "tools": sorted({finding.tool for finding in group}),
                })

        counts = (len(detected), len(false_alarms), len(labeled - detected))
        detected_by[mode] = detected
        modes[mode] = {
            "true_positives": counts[0],
            "false_positives": counts[1],
            "false_negatives": counts[2],
            **metrics(*counts),
            "seconds": median_seconds(measured, scored, tools),
            "failed_files": len({name for name, tool in failures if tool in tools}),
            "unscored": unscored,
            "missed": sorted(labeled - detected),
            "false_alarms": false_alarms,
        }

    bandit, semgrep = detected_by["Bandit only"], detected_by["Semgrep only"]

    return {
        "environment": record,
        "runs": runs,
        "line_slack": LINE_SLACK,
        "labeled_defects": len(labeled),
        "files": {
            "scored": scored,
            "failed": [
                {"file": name, "tool": tool, "error": error}
                for (name, tool), error in sorted(failures.items())],
            "changed_between_runs": changed,
        },
        "modes": modes,
        "overlap": {
            "both": sorted(bandit & semgrep),
            "bandit_only": sorted(bandit - semgrep),
            "semgrep_only": sorted(semgrep - bandit),
            "neither": sorted(labeled - bandit - semgrep),
        },
        #every report from the first run, so each score can be checked later
        "results": [
            {**first[name][0][tool].model_dump(mode="json"), "file": name}
            for name in names for tool in TOOLS],
    }


def ratio(value):
    return "n/a" if value is None else f"{value:.2f}"


def table(report):
    #a markdown table for the report, followed by what needs a person to look at it
    modes = [report["modes"][mode] for mode in MODES]
    overlap, files = report["overlap"], report["files"]

    rows = [
        ("True positives", [m["true_positives"] for m in modes]),
        ("False positives", [m["false_positives"] for m in modes]),
        ("False negatives", [m["false_negatives"] for m in modes]),
        ("Precision", [ratio(m["precision"]) for m in modes]),
        ("Recall", [ratio(m["recall"]) for m in modes]),
        ("F1", [ratio(m["f1"]) for m in modes]),
        ("Defects found by both tools", ["", "", len(overlap["both"])]),
        ("Defects found by this tool only",
         [len(overlap["bandit_only"]), len(overlap["semgrep_only"]), ""]),
        ("Runtime in seconds (median)", [ratio(m["seconds"]) for m in modes]),
        ("Files with a failed scan", [m["failed_files"] for m in modes]),
        ("Reports with no category (not scored)", [m["unscored"] for m in modes]),
    ]

    lines = ["| Measure | " + " | ".join(MODES) + " |", "|---|---|---|---|"]
    lines += [f"| {name} | " + " | ".join(map(str, values)) + " |" for name, values in rows]
    lines += [
        "",
        f"Scored files: {len(files['scored'])}. Labeled defects: {report['labeled_defects']}. "
        f"Runs: {report['runs']}. Both tools ran one after the other.",
    ]

    for mode in MODES:
        if report["modes"][mode]["missed"]:
            lines.append(f"Missed by {mode}: {', '.join(report['modes'][mode]['missed'])}")
    for alarm in report["modes"]["Both tools"]["false_alarms"]:
        lines.append(
            f"Check by hand: {alarm['file']} line {alarm['line']} matches no label "
            f"({alarm['category']}, {', '.join(alarm['tools'])})")
    for item in files["failed"]:
        reason = item["error"].split("\n")[0][:200]
        lines.append(f"Not scored: {item['file']} ({item['tool']}: {reason})")
    for name in files["changed_between_runs"]:
        lines.append(f"Warning: results for {name} changed between runs")

    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="scanner_comparison",
        description="Compare Bandit, Semgrep and both on labeled test files.")
    parser.add_argument("folder", help="folder with the test files and labels.json")
    parser.add_argument("--runs", type=int, default=3, help="number of runs used for timing")
    parser.add_argument("--output", help="new JSON file for the full results")
    args = parser.parse_args(argv)

    if args.runs < 1:
        parser.error("--runs must be at least 1")

    output = Path(args.output).resolve() if args.output else None
    if output and output.is_relative_to(Path(args.folder).resolve()):
        parser.error("save the results outside the folder of test files")
    if output and output.exists():
        parser.error(f"{args.output} already exists, so choose a new name")

    #checked before scanning, so a long run is not lost to a bad output place
    if output:
        try:
            output.parent.mkdir(parents=True, exist_ok=True)
        except OSError as problem:
            parser.error(f"the results cannot be saved there: {problem}")

    try:
        report = compare(args.folder, args.runs)
    except ValueError as problem:
        parser.error(str(problem))

    print(table(report))

    if output:
        #"x" never replaces an existing file
        with output.open("x", encoding="utf-8") as file:
            json.dump(report, file, indent=2)

    if not report["files"]["scored"]:
        parser.exit(1, "No file could be scored. Is the virtual environment activated?\n")


if __name__ == "__main__":
    main()
