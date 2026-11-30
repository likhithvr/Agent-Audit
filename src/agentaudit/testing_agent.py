#adds an ai review to the testing tools without changing their implementation
import os
from pathlib import Path

from agentaudit.ai_step import add_ai_review
from agentaudit.findings import ReviewResult
from agentaudit.redaction import hide_text

IGNORED_FOLDERS = {"venv", "env", "build", "dist", "node_modules", "__pycache__"}


def review_test_tools(project):
    from agentaudit.test_reviewer import review_tests
    return review_tests(project)


def selected_sources(project, files):
    selected = []
    for file in files:
        path = (project / file).resolve()
        if not path.is_relative_to(project) or not path.is_file() or path.suffix not in (".py", ".pyw"):
            raise ValueError("testing sources must be Python files inside the project")
        if str(path) not in selected:
            selected.append(str(path))
    if not selected:
        raise ValueError("select at least one source file for the testing agent")
    return selected


def related_tests(project):
    selected = []
    for folder, dirs, names in os.walk(project, followlinks=False):
        dirs[:] = sorted(name for name in dirs
                         if not name.startswith(".") and name not in IGNORED_FOLDERS)
        for name in sorted(names):
            if not (name == "conftest.py" or
                    name.endswith(".py") and (name.startswith("test_") or name.endswith("_test.py"))):
                continue
            path = (Path(folder) / name).resolve()
            if not path.is_relative_to(project):
                raise ValueError("a related test file points outside the project")
            selected.append(path)
    return selected


def failures(project, problem, tools=("pytest", "coverage")):
    message = hide_text(f"{type(problem).__name__}: {problem}", set())
    return [ReviewResult(reviewer="testing", tool=tool, file=str(project),
                         status="failed", error=message) for tool in tools]


def normalize_results(results, project):
    normalized = []
    for result in results:
        if not isinstance(result, ReviewResult) or result.reviewer != "testing":
            raise ValueError("testing tools returned an invalid review result")
        findings = []
        for finding in result.findings:
            path = (project / finding.file).resolve()
            if not path.is_relative_to(project):
                raise ValueError("a testing finding points outside the project")
            findings.append(finding.model_copy(update={"file": str(path)}))
        normalized.append(result.model_copy(update={"findings": tuple(findings)}))
    if not normalized:
        raise ValueError("testing tools returned no results")
    return normalized


def scoped_results(results, target, project):
    positions = [[i for i, finding in enumerate(result.findings)
                  if finding.file in (target, str(project))] for result in results]
    scoped = [result.model_copy(update={
        "findings": tuple(result.findings[i] for i in indices)})
        for result, indices in zip(results, positions)]
    return scoped, positions


def restore_notes(results, updated, positions):
    restored = []
    for result, annotated, indices in zip(results, updated, positions):
        findings = list(result.findings)
        for index, finding in zip(indices, annotated.findings):
            findings[index] = finding
        restored.append(result.model_copy(update={
            "findings": tuple(findings), "error": annotated.error}))
    return restored


def testing_agent(project, files, *, trusted_tests=False, use_ai=True, ask=None, log=None):
    project = Path(project).resolve()
    if not trusted_tests:
        return failures(project, ValueError("only execute trusted sample projects"))
    if not project.is_dir():
        raise ValueError("testing project must be a directory")
    selected = selected_sources(project, files)
    try:
        tools = normalize_results(review_test_tools(str(project)), project)
    except Exception as problem:
        tools = failures(project, problem)
    if not use_ai:
        return tools
    try:
        context = related_tests(project)
    except Exception as problem:
        refused = [item for target in selected for item in failures(target, problem, ("llm",))]
        if log:
            for result in refused:
                log({"reviewer": "testing", "file": result.file, "model": None,
                     "requests": 0, "input_tokens": 0, "output_tokens": 0,
                     "accepted": 0, "rejected": [], "seconds": 0,
                     "status": "failed", "error": result.error})
        return tools + refused

    ai_results = []
    for target in selected:
        scoped, positions = scoped_results(tools, target, project)
        reviewed = add_ai_review(
            "testing", target, scoped, ask=ask, log=log, related_files=context)
        tools = restore_notes(tools, reviewed[:-1], positions)
        ai_results.append(reviewed[-1])
    return tools + ai_results
