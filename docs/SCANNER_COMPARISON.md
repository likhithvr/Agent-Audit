# Scanner comparison

This compares Bandit alone, Semgrep alone and both together on test files that a person has labeled. The scanners only read the files. Nothing in them is run.

## Test files

Put the `.py` files in one folder with a `labels.json` file. [examples/comparison](../examples/comparison) shows the format. Those two files only show the format and are not evaluation data.

~~~json
{
  "files": {
    "unsafe_search.py": [
      {"id": "search-sql", "category": "sql-injection", "start": 2, "end": 3}
    ],
    "safe_search.py": []
  }
}
~~~

- Every file needs an entry. A safe file gets an empty list.
- `id` must be different for every defect. A `note` is optional.
- `category` is one of `command-injection`, `code-injection`, `sql-injection`, `hardcoded-credential` or `unsafe-deserialization`.
- `start` and `end` cover the lines from where the unsafe value is built to where it is used.
- Include safe code that looks like the unsafe code. Leave at least one blank line between it and a labeled defect, or use a separate file.
- Someone who did not write the Semgrep rules should write and label the files. Do not reuse examples that were used to develop the rules.
- Use made-up values only, never real passwords, keys or customer data.

## Scoring rules

These are set before the first run.

1. A report detects a defect when it has the same category and is on the labeled lines or one line away. Both tools report an unsafe default value as covering the whole function, so only the lines before the function body count for such a report.
2. A report counts only for its closest defect. If two are equally close, it counts for one that no other report covers.
3. A defect counts once, however many reports it gets. One report counts for one defect at most.
4. A report that matches no label is a false positive. If both tools report the same place, it counts once.
5. Reports with no category, such as Bandit's note that `subprocess` is imported, are counted but not scored. A Bandit check outside the five categories therefore gets no credit and no penalty.
6. If either tool fails on a file, that file is left out of all three columns and listed.
7. Precision is TP / (TP + FP). Recall is TP / (TP + FN). F1 is 2 × precision × recall / (precision + recall). A value with nothing to divide by is shown as n/a.
8. "Both tools" combines the same two scans. It gets no extra rules or settings.
9. Runtime is the middle value (median) of the total time for the scored files over all runs. The combined time is measured with the two scanners running one after the other. Each scan stops after 60 seconds.

Check every false positive by hand. If one turns out to be a real defect that was not labeled, add the label, run again and say so with the results. If the rules change after results have been seen, say so and test on new files.

## Run

~~~bash
source .venv/bin/activate
PYTHONPATH=src python -m agentaudit.scanner_comparison path/to/folder --output reports/comparison.json
~~~

The table is printed. The saved file holds the scores, every report from the first run, any failures, the tool versions and a fingerprint of each input file and rule file. It cannot replace an existing file. Git ignores `reports/`, so keep a copy of any results you quote. The command ends with an error if no file could be scored.

## Limits

The results describe only the files that were tested. A small set written by the team does not show how well either tool works on real financial software.
