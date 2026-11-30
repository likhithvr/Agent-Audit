import json
import textwrap

import pytest

from agentaudit import financial_reviewer, security_reviewer
from agentaudit.financial_reviewer import review_financial
from agentaudit.financial_runner import run_financial_check
from agentaudit.gemini_runner import ModelAnswer
from agentaudit.workflow import default_handlers


def source(tmp_path, body, *, parameters="balance, amount"):
    path = tmp_path / "bank.py"
    path.write_text(f"def withdraw({parameters}):\n" + textwrap.indent(textwrap.dedent(body).strip(), "    ") + "\n")
    return path


def debits(path):
    return [item for item in run_financial_check(path) if item["rule"] == "missing-positive-amount-guard"]


@pytest.mark.parametrize("body", [
    "return balance - amount",
    "balance -= amount\nreturn balance",
    "if balance > 0:\n    balance -= amount",
    "if amount > 0:\n    pass\nbalance -= amount",
    "if amount < 0:\n    raise ValueError()\nbalance -= amount",
    "if amount != 0:\n    balance -= amount",
    "if amount <= 0:\n    print('invalid')\nbalance -= amount",
    "if amount > 0 or balance > 0:\n    balance -= amount",
    "assert amount > 0\nbalance -= amount",
    "validate_amount(amount)\nbalance -= amount",
    "if amount <= 0:\n    raise ValueError()\namount = -1\nbalance -= amount",
    "if amount <= 0:\n    return\namount, other = (-1, 2)\nbalance -= amount",
    "if amount > 0 and (amount := -1):\n    balance -= amount",
])
def test_debits_without_a_recognized_dominating_check_are_reported(tmp_path, body):
    found = debits(source(tmp_path, body))
    assert len(found) == 1


@pytest.mark.parametrize("body", [
    "if amount <= 0:\n    raise ValueError()\nreturn balance - amount",
    "if amount <= 0:\n    return False\nbalance -= amount",
    "if amount > 0:\n    balance -= amount",
    "if 0 < amount:\n    balance -= amount",
    "if not amount <= 0:\n    balance -= amount",
    "if not amount > 0:\n    return\nbalance -= amount",
    "if amount <= 0 or blocked:\n    raise ValueError()\nbalance -= amount",
    "if amount > 0 and not blocked:\n    balance -= amount",
    "if amount >= 1:\n    return balance - amount",
    "if amount < 1:\n    return\nreturn balance - amount",
    "if amount == 1:\n    return balance - amount",
    "if amount != 1:\n    return\nreturn balance - amount",
    "if 0 < amount <= balance:\n    return balance - amount",
    "if amount > 0:\n    pass\nelse:\n    return\nbalance -= amount",
    "if blocked:\n    return\nif amount <= 0:\n    return\nbalance -= amount",
    "if amount <= 0:\n    return\namount: int\nbalance -= amount",
    "return balance - amount if amount > 0 else balance",
    "return amount > 0 and balance - amount",
    "return amount <= 0 or balance - amount",
    "if False:\n    balance -= amount",
    "raise ValueError()\nbalance -= amount",
])
def test_recognized_checks_guard_only_reachable_debits(tmp_path, body):
    assert debits(source(tmp_path, body)) == []


def test_safe_branch_does_not_hide_an_unguarded_branch(tmp_path):
    path = source(tmp_path, """
        if amount > 0:
            balance -= amount
        else:
            balance -= amount
    """)
    finding, = debits(path)
    assert finding["line"] == 5


@pytest.mark.parametrize("expression", [
    "self.balance -= amount", "accounts[sender] -= amount",
    "account['balance'] -= amount", "new_balance = available_balance - amount",
])
def test_named_financial_balances_are_recognized(tmp_path, expression):
    assert len(debits(source(tmp_path, expression))) == 1


def test_other_subtractions_and_functions_without_amount_are_outside_the_rule(tmp_path):
    path = source(tmp_path, "quantity -= amount\nreturn counter - amount")
    assert debits(path) == []
    path.write_text("def calculate(balance, quantity):\n    return balance - quantity\n")
    assert debits(path) == []


def test_nested_functions_do_not_inherit_an_outer_guard(tmp_path):
    path = source(tmp_path, """
        if amount <= 0:
            return
        def inner(balance, amount):
            return balance - amount
        return inner
    """)
    finding, = debits(path)
    assert finding["line"] == 5


def test_async_functions_and_complex_paths_remain_visible(tmp_path):
    path = tmp_path / "bank.py"
    path.write_text("async def debit(balance, amount):\n    return balance - amount\n")
    assert len(debits(path)) == 1
    source(tmp_path, "if amount <= 0:\n    return\ntry:\n    pass\nexcept Exception:\n    amount = -1\nbalance -= amount")
    assert len(debits(path)) == 1


@pytest.mark.parametrize("declaration, call", [
    ("from decimal import Decimal", "Decimal(0.1)"),
    ("from decimal import Decimal as Money", "Money(1e-2)"),
    ("import decimal", "decimal.Decimal(-0.1)"),
    ("import decimal as money", "money.Decimal(value=0.01)"),
])
def test_inexact_float_literals_in_decimal_constructors_are_reported(tmp_path, declaration, call):
    path = tmp_path / "bank.py"
    path.write_text(f"{declaration}\nvalue = {call}\n")
    finding, = run_financial_check(path)
    assert finding == {"rule": "decimal-from-inexact-float", "line": 2, "end_line": 2}


@pytest.mark.parametrize("code", [
    "from decimal import Decimal\nvalue = Decimal('0.1')",
    "from decimal import Decimal\nvalue = Decimal(10)",
    "from decimal import Decimal\nvalue = Decimal(0.5)",
    "from decimal import Decimal\nvalue = Decimal(-0.0)",
    "from decimal import Decimal\nvalue = Decimal(1e999)",
    "import decimal\nvalue = decimal.Decimal.from_float(0.1)",
    "def Decimal(value):\n    return value\nvalue = Decimal(0.1)",
    "from decimal import Decimal\nDecimal = custom\nvalue = Decimal(0.1)",
    "from decimal import Decimal\ndef f(Decimal):\n    return Decimal(0.1)",
    "from decimal import Decimal\nfrom other import Decimal\nvalue = Decimal(0.1)",
    "from decimal import Decimal\nfrom other import *\nvalue = Decimal(0.1)",
    "from decimal import Decimal\nimport decimal as Decimal\nvalue = Decimal(0.1)",
    "from decimal import Decimal\ntry:\n    action()\nexcept Exception as Decimal:\n    value = Decimal(0.1)",
])
def test_exact_values_explicit_float_conversions_and_uncertain_bindings_are_not_flagged(tmp_path, code):
    path = tmp_path / "bank.py"
    path.write_text(code + "\n")
    assert run_financial_check(path) == []


def test_check_never_executes_source_and_preserves_real_evidence(tmp_path):
    path = tmp_path / "bank.py"
    path.write_text("raise AssertionError('must not execute')\n\x0c\ndef withdraw(balance, amount):\n    return balance - amount\n")
    result = review_financial(path)
    assert result.status == "completed"
    finding, = result.findings
    assert (finding.line, finding.end_line) == (4, 4)
    assert finding.evidence == "return balance - amount"
    assert (finding.reviewer, finding.tool, finding.category, finding.source) == (
        "security", "finance-check", "money-logic", "tool")


@pytest.mark.parametrize("contents, suffix", [("def broken(:\n", ".py"), ("amount = 1\n", ".txt")])
def test_unusable_input_is_a_failed_review(tmp_path, contents, suffix):
    path = tmp_path / f"bank{suffix}"
    path.write_text(contents)
    result = review_financial(path)
    assert result.status == "failed" and result.error and result.findings == ()


def test_missing_input_is_not_a_clean_review(tmp_path):
    assert review_financial(tmp_path / "missing.py").status == "failed"


@pytest.fixture
def native_stubs(monkeypatch):
    monkeypatch.setattr(security_reviewer, "run_bandit", lambda target: [])
    monkeypatch.setattr(security_reviewer, "run_semgrep", lambda target: [])


def test_comparison_api_still_runs_only_the_frozen_native_pair(tmp_path, native_stubs, monkeypatch):
    path = source(tmp_path, "return balance - amount")
    def refuse(target):
        pytest.fail("native comparison must not run the post-study financial tool")
    monkeypatch.setattr(security_reviewer, "review_financial", refuse)
    assert [item.tool for item in security_reviewer.review_security(path)] == ["bandit", "semgrep"]


def test_security_agent_supplies_the_financial_finding_to_ai_and_preserves_it(tmp_path, native_stubs):
    path = source(tmp_path, "return balance - amount")
    (tmp_path / "SYNTHETIC").write_text("synthetic\n")
    sent = []
    def ask(instructions, request):
        sent.append(request)
        return ModelAnswer(json.dumps({"findings": [], "notes": [
            {"finding": "T1", "likely_false_alarm": True, "note": "Review validation in callers."}]}),
            "stand-in", 100, 20)
    results = security_reviewer.security_agent(path, ask=ask)
    assert [item.tool for item in results] == ["bandit", "semgrep", "finance-check", "llm"]
    assert "finance-check: completed" in sent[0]
    finding, = results[2].findings
    assert finding.ai_note == "Review validation in callers." and finding.likely_false_positive
    assert finding.rule_id == "missing-positive-amount-guard"


def test_tools_only_workflow_enables_financial_checks(tmp_path, native_stubs):
    path = source(tmp_path, "return balance - amount")
    results = default_handlers(use_ai=False)["security"](path)
    assert [item.tool for item in results] == ["bandit", "semgrep", "finance-check"]
    assert results[2].findings


def test_financial_failure_keeps_both_native_results(tmp_path, native_stubs, monkeypatch):
    path = source(tmp_path, "return balance - amount")
    def broken(target):
        raise RuntimeError("financial parser unavailable")
    monkeypatch.setattr(financial_reviewer, "run_financial_check", broken)
    results = security_reviewer.review_security(path, financial=True)
    assert [item.status for item in results] == ["completed", "completed", "failed"]


def test_financial_evidence_and_errors_use_shared_secret_filters(tmp_path, monkeypatch):
    fake = "made-up-connection-391"
    path = source(tmp_path, f'return balance - amount  # postgres://demo:{fake}@db/payments')
    result = review_financial(path)
    assert result.findings and fake not in result.model_dump_json()
    def broken(target):
        raise RuntimeError(f"Cannot connect to postgres://demo:{fake}@db/payments")
    monkeypatch.setattr(financial_reviewer, "run_financial_check", broken)
    result = review_financial(path)
    assert result.status == "failed" and fake not in result.model_dump_json()
