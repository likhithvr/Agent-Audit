"""Local financial review heuristics. Reads syntax; never executes source."""
import ast
import math
from decimal import Decimal
from pathlib import Path

from agentaudit.semgrep_runner import check_source

DEFINITIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)


def monetary(node):
    if isinstance(node, ast.Name):
        return node.id == "balance" or node.id.endswith("_balance")
    if isinstance(node, ast.Attribute):
        return node.attr == "balance" or node.attr.endswith("_balance")
    if isinstance(node, ast.Subscript):
        if isinstance(node.slice, ast.Constant) and node.slice.value == "balance":
            return True
        owner = getattr(node.value, "id", getattr(node.value, "attr", ""))
        return owner in ("accounts", "balances", "account_balances")
    return False


def amount(node):
    return isinstance(node, ast.Name) and node.id == "amount"


def writes_amount(node):
    return any(amount(child) and isinstance(child.ctx, (ast.Store, ast.Del))
               for child in ast.walk(node))


def number(node):
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.USub, ast.UAdd)):
        value = number(node.operand)
        return -value if value is not None and isinstance(node.op, ast.USub) else value
    if isinstance(node, ast.Constant) and type(node.value) in (int, float):
        return node.value
    return None


def positive_comparison(left, operator, right, truth):
    if amount(right):
        left, right = right, left
        reverse = {ast.Lt: ast.Gt, ast.LtE: ast.GtE, ast.Gt: ast.Lt, ast.GtE: ast.LtE}
        operator = reverse.get(type(operator), type(operator))()
    bound = number(right)
    if not amount(left) or bound is None:
        return False
    if truth:
        return ((isinstance(operator, ast.Gt) and bound >= 0)
                or (isinstance(operator, (ast.GtE, ast.Eq)) and bound > 0))
    return ((isinstance(operator, ast.LtE) and bound >= 0)
            or (isinstance(operator, (ast.Lt, ast.NotEq)) and bound > 0))


def positive_condition(node, truth):
    if writes_amount(node):
        return False
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return positive_condition(node.operand, not truth)
    if isinstance(node, ast.BoolOp):
        choices = [positive_condition(value, truth) for value in node.values]
        # True AND / false OR require every term to hold; any one can guard amount.
        return any(choices) if isinstance(node.op, ast.And) == truth else all(choices)
    if isinstance(node, ast.Compare):
        sides = [node.left, *node.comparators]
        choices = [positive_comparison(left, op, right, truth)
                   for left, op, right in zip(sides, node.ops, sides[1:])]
        return any(choices) if truth else all(choices)
    return False


def merge_paths(*states):
    remaining = [state for state in states if state is not None]
    return all(remaining) if remaining else None


class DebitChecks:
    def __init__(self):
        self.found = {}

    def report(self, node):
        key = (node.lineno, node.end_lineno)
        self.found[key] = {"rule": "missing-positive-amount-guard",
                           "line": node.lineno, "end_line": node.end_lineno}

    def expression(self, node, checked):
        if node is None or isinstance(node, DEFINITIONS):
            return checked
        if isinstance(node, ast.IfExp):
            checked = self.expression(node.test, checked)
            return merge_paths(
                self.expression(node.body, checked or positive_condition(node.test, True)),
                self.expression(node.orelse, checked or positive_condition(node.test, False)))
        if isinstance(node, ast.BoolOp):
            return self.boolean_expression(node, checked)
        if isinstance(node, ast.NamedExpr):
            checked = self.expression(node.value, checked)
            return False if amount(node.target) else checked
        for child in ast.iter_child_nodes(node):
            checked = self.expression(child, checked)
        if (isinstance(node, ast.BinOp) and isinstance(node.op, ast.Sub)
                and monetary(node.left) and amount(node.right) and not checked):
            self.report(node)
        return checked

    def boolean_expression(self, node, checked):
        states = []
        for value in node.values:
            checked = self.expression(value, checked)
            states.append(checked)
            checked = checked or positive_condition(value, isinstance(node.op, ast.And))
        return merge_paths(*states)

    def branch(self, node, checked):
        checked = self.expression(node.test, checked)
        if isinstance(node.test, ast.Constant):
            return self.block(node.body if node.test.value else node.orelse, checked)
        return merge_paths(
            self.block(node.body, checked or positive_condition(node.test, True)),
            self.block(node.orelse, checked or positive_condition(node.test, False)))

    def compound(self, node):
        # No inferred guard crosses loops, try/with or match. Branch-local
        # checks are still read, but callers must review these complex paths.
        for field in ("body", "orelse", "finalbody"):
            self.block(getattr(node, field, ()), False)
        for handler in getattr(node, "handlers", ()):
            self.block(handler.body, False)
        for case in getattr(node, "cases", ()):
            self.expression(case.guard, False)
            self.block(case.body, False)
        for field in ("test", "iter", "subject"):
            self.expression(getattr(node, field, None), False)
        for item in getattr(node, "items", ()):
            self.expression(item.context_expr, False)
        return False

    def assignment(self, node, checked):
        if isinstance(node, ast.AnnAssign) and node.value is None:
            return checked
        checked = self.expression(node.value, checked)
        if (isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Sub)
                and monetary(node.target) and amount(node.value) and not checked):
            self.report(node)
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        if any(writes_amount(target) for target in targets):
            return False
        return checked

    def statement(self, node, checked):
        if isinstance(node, DEFINITIONS):
            return checked
        if isinstance(node, ast.If):
            return self.branch(node, checked)
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            return self.assignment(node, checked)
        if isinstance(node, (ast.Return, ast.Raise)):
            self.expression(node, checked)
            return None
        if isinstance(node, (ast.For, ast.AsyncFor, ast.While, ast.Try, ast.TryStar,
                             ast.With, ast.AsyncWith, ast.Match)):
            return self.compound(node)
        if isinstance(node, ast.Delete) and any(amount(target) for target in node.targets):
            return False
        return self.expression(node, checked)

    def block(self, nodes, checked=False):
        for node in nodes:
            if checked is None:
                break
            checked = self.statement(node, checked)
        return checked


def debit_findings(tree):
    checker = DebitChecks()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            parameters = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
            if any(argument.arg == "amount" for argument in parameters):
                checker.block(node.body)
    return list(checker.found.values())


def decimal_import(node):
    modules, constructors = set(), set()
    if isinstance(node, ast.Import):
        modules.update(alias.asname or alias.name for alias in node.names if alias.name == "decimal")
    if isinstance(node, ast.ImportFrom) and node.module == "decimal" and not node.level:
        constructors.update(alias.asname or alias.name for alias in node.names if alias.name == "Decimal")
    return modules, constructors


def import_shadows(tree):
    shadows = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            modules, constructors = decimal_import(node) if node in tree.body else (set(), set())
            names = {alias.asname or alias.name.split(".")[0] for alias in node.names}
            shadows.update(names - modules - constructors)
    return shadows


def decimal_aliases(tree):
    modules, constructors = set(), set()
    for node in tree.body:
        imported_modules, imported_constructors = decimal_import(node)
        modules.update(imported_modules)
        constructors.update(imported_constructors)
    # Suppress uncertain bindings rather than guessing that a shadowed name is
    # still the standard-library constructor, even in another local scope.
    rebound = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)
               and isinstance(node.ctx, (ast.Store, ast.Del))}
    rebound.update(node.arg for node in ast.walk(tree) if isinstance(node, ast.arg))
    rebound.update(node.name for node in ast.walk(tree) if isinstance(node, DEFINITIONS)
                   and hasattr(node, "name"))
    rebound.update(import_shadows(tree))
    rebound.update(node.name for node in ast.walk(tree)
                   if isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name)
    rebound.update(modules & constructors)
    if "*" in rebound:
        return set(), set()
    return modules - rebound, constructors - rebound


def decimal_findings(tree):
    modules, constructors = decimal_aliases(tree)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        direct = isinstance(node.func, ast.Name) and node.func.id in constructors
        qualified = (isinstance(node.func, ast.Attribute) and node.func.attr == "Decimal"
                     and isinstance(node.func.value, ast.Name) and node.func.value.id in modules)
        if not (direct or qualified):
            continue
        value = node.args[0] if node.args else next(
            (item.value for item in node.keywords if item.arg == "value"), None)
        value = number(value)
        if type(value) is float and math.isfinite(value) and Decimal(value) != Decimal(str(value)):
            yield {"rule": "decimal-from-inexact-float", "line": node.lineno, "end_line": node.end_lineno}


def run_financial_check(target):
    path = Path(target)
    if not path.is_file():
        if not path.exists():
            raise FileNotFoundError(f"Financial check target does not exist: {target}")
        raise ValueError("Financial check target must be a file")
    if path.suffix.lower() not in (".py", ".pyw"):
        raise ValueError("Financial check target must be a Python file")
    check_source(path, target)
    tree = ast.parse(path.read_bytes())
    return sorted([*debit_findings(tree), *decimal_findings(tree)],
                  key=lambda item: (item["line"], item["rule"]))
