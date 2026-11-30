#finds database and network calls that run again on every pass of a loop
import ast
import re
from pathlib import Path

from agentaudit.semgrep_runner import check_source

# objects that have an execute method but are not a database
NOT_A_DATABASE = re.compile(r"(?i)(executor|use_?case|workflow|command|agent|reviewer|task|tool)s?$")
# names that show an object talks to a database, for methods that are common elsewhere
SESSION = re.compile(r"(?i)session$")
DATABASE = re.compile(r"(?i)(session|database|^db|_db)$")
CONNECTION = re.compile(r"(?i)(conn|connection|session|database|^db|_db)$")
# django reads the database through Model.objects
MANAGER_METHODS = {"get", "filter", "exclude", "all", "create", "count"}
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "request"}

COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)
# code inside these runs when it is called, not where it is written
DEFINITIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)


def written_name(node):
    #the text of a call such as connection.cursor().execute, without its inputs
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{written_name(node.value)}.{node.attr}"
    if isinstance(node, ast.Call):
        return f"{written_name(node.func)}()"
    return "..."


def rule_for(name):
    owner, _, method = name.rpartition(".")
    #the object the method belongs to, such as "cursor" in self.cursor.execute
    last = owner.rpartition(".")[2].removesuffix("()")

    network = (
        name in ("urlopen", "urllib.request.urlopen")
        or (owner in ("requests", "httpx") and method in HTTP_METHODS))
    #self.execute is left out, because it is usually a command and not a database
    runs_sql = (
        method in ("execute", "executescript") and owner not in ("", "self")
        and not NOT_A_DATABASE.search(last))
    reads = (
        (method in ("query", "scalar", "scalars") and DATABASE.search(last))
        or (method == "get" and SESSION.search(last))
        or (method in MANAGER_METHODS and last == "objects"))

    if network:
        return "network-call-in-loop"
    if runs_sql or reads:
        return "database-call-in-loop"
    if method == "commit" and CONNECTION.search(last):
        return "commit-in-loop"
    return None


def repeated_calls(node, loop=None):
    #yields each call that is inside a loop, with the line where that loop starts
    if isinstance(node, DEFINITIONS):
        loop = None

    if isinstance(node, (ast.For, ast.AsyncFor)):
        #what the loop walks over is read once, and "else" runs once afterwards
        once, every_pass = [node.iter, node.target, *node.orelse], node.body
    elif isinstance(node, ast.While):
        once, every_pass = node.orelse, [node.test, *node.body]
    elif isinstance(node, COMPREHENSIONS):
        first, *others = node.generators
        results = [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
        once, every_pass = [first.iter], [*results, first.target, *first.ifs, *others]
    else:
        if isinstance(node, ast.Call) and loop:
            yield node, loop
        once, every_pass = ast.iter_child_nodes(node), []

    for child in once:
        yield from repeated_calls(child, loop)
    for child in every_pass:
        yield from repeated_calls(child, node.lineno)


def run_loop_check(target):
    #this function will check one Python file and return the repeated calls
    target_path = Path(target)

    if not target_path.is_file():
        if not target_path.exists():
            raise FileNotFoundError(f"Loop check target does not exist: {target}")

        raise ValueError(f"Loop check target must be a file: {target}")

    if target_path.suffix.lower() not in (".py", ".pyw"):
        raise RuntimeError(f"Scan errors: {target} is not a Python file")

    #rejects broken files. parsing only reads the code and never runs it
    check_source(target_path, target)

    findings = []
    for call, loop in repeated_calls(ast.parse(target_path.read_bytes())):
        name = written_name(call.func)
        rule = rule_for(name)
        if rule:
            findings.append({
                "rule": rule, "call": name, "loop_line": loop,
                "line": call.lineno, "end_line": call.end_lineno})

    return sorted(findings, key=lambda item: (item["line"], item["call"]))
