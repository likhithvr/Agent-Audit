#runs reviewers in a fixed order and keeps partial results when a reviewer fails
from pathlib import Path
from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from agentaudit.findings import ReviewResult
from agentaudit.maintainability_reviewer import maintainability_agent, review_maintainability
from agentaudit.performance_reviewer import performance_agent, review_performance
from agentaudit.redaction import hide_text
from agentaudit.security_reviewer import review_security, security_agent

REVIEWERS = ("security", "maintainability", "testing", "performance")


class ReviewState(TypedDict, total=False):
    project: str
    files: list[str]
    results: list[ReviewResult]
    report: dict
    aggregation_error: str


def failed(reviewer, target, problem, tools=("workflow",)):
    message = hide_text(f"{type(problem).__name__}: {problem}", set())
    return [ReviewResult(
        reviewer=reviewer, tool=tool, status="failed", file=target, error=message)
        for tool in tools]


def default_handlers(*, files=(), trusted_tests=False, use_ai=True, ask=None, log=None):
    def testing(project):
        if not trusted_tests:
            return failed("testing", project, ValueError(
                "tests execute code; explicitly enable trusted tests for your own samples"),
                ("pytest", "coverage"))
        #import only after permission to run project code has been given
        from agentaudit.testing_agent import testing_agent
        return testing_agent(project, files, trusted_tests=True, use_ai=use_ai, ask=ask, log=log)

    return {
        "security": (lambda target: security_agent(target, ask=ask, log=log)) if use_ai
        else (lambda target: review_security(target, financial=True)),
        "maintainability": (lambda target: maintainability_agent(target, ask=ask, log=log))
        if use_ai else review_maintainability,
        "testing": testing,
        "performance": (lambda target: performance_agent(target, ask=ask, log=log))
        if use_ai else review_performance,
    }


def reviewer_node(reviewer, handler):
    def run(state):
        results = list(state["results"])
        targets = [state["project"]] if reviewer == "testing" else state["files"]
        for target in targets:
            try:
                returned = list(handler(target))
                if not returned or any(
                    not isinstance(item, ReviewResult) or item.reviewer != reviewer
                    for item in returned
                ):
                    raise ValueError("reviewer returned no results or results for another reviewer")
                results.extend(returned)
            except Exception as problem:
                results.extend(failed(reviewer, target, problem))
        return {"results": results}
    return run


def aggregate_node(aggregate):
    def run(state):
        try:
            report = aggregate(state["results"])
            if not isinstance(report, dict):
                raise ValueError("aggregator returned an invalid report")
            return {"report": report}
        except Exception as problem:
            return {"aggregation_error": hide_text(f"{type(problem).__name__}: {problem}", set())}
    return run


def build_workflow(handlers, aggregate=None):
    graph = StateGraph(ReviewState)
    previous = START
    #sequential calls keep api usage bounded and preserve predictable report order
    for reviewer in REVIEWERS:
        graph.add_node(reviewer, reviewer_node(reviewer, handlers[reviewer]))
        graph.add_edge(previous, reviewer)
        previous = reviewer
    if aggregate is not None:
        graph.add_node("aggregate", aggregate_node(aggregate))
        graph.add_edge(previous, "aggregate")
        previous = "aggregate"
    graph.add_edge(previous, END)
    return graph.compile()


def review_files(project, files):
    root = Path(project).resolve()
    if not root.is_dir():
        raise ValueError("review project must be a directory")
    selected = []
    for file in files:
        path = (root / file).resolve()
        if not path.is_relative_to(root) or not path.is_file() or path.suffix not in (".py", ".pyw"):
            raise ValueError("review files must be existing Python files inside the project")
        if str(path) not in selected:
            selected.append(str(path))
    if not selected:
        raise ValueError("select at least one Python file to review")
    return str(root), selected


def run_review(project, files, *, handlers=None, aggregate=None,
               trusted_tests=False, use_ai=True, ask=None, log=None):
    root, selected = review_files(project, files)
    runs = handlers if handlers is not None else default_handlers(
        files=selected, trusted_tests=trusted_tests, use_ai=use_ai, ask=ask, log=log)
    return build_workflow(runs, aggregate).invoke({
        "project": root, "files": selected, "results": []})
