# Financial static checks

The normal Security agent and tools-only workflow include a third tool,
`finance-check`, alongside Bandit and Semgrep. It reads Python syntax without
importing or executing the reviewed source. Findings use the shared `money-logic`
category, retain their rule IDs and real source evidence, and reach the same AI
note and aggregation stages as other tool findings. A failed financial scan
preserves the two native scanner results. Human review remains required.

## Implemented rules

`missing-positive-amount-guard` reports a medium-severity review advisory when a
function with a parameter named `amount` subtracts that name directly from a
recognizable monetary balance without a recognized local positive-amount check.
Recognized balances include `balance`, names/attributes ending `_balance`,
`self.balance`, `account["balance"]` and entries in `accounts`/`balances`.
The rule covers subtraction expressions and `-=`; it does not follow computed
amount aliases or application-specific debit methods.

The checker tracks simple `if` paths, positive comparisons, boolean conditions,
conditional expressions and terminating `return`/`raise` rejection paths. A check
must guard the actual debit; a comparison in an unrelated branch is insufficient.
Reassigning `amount` invalidates the recognized check. An `assert` is not accepted
as a production amount check. Nested functions are analyzed independently.

This is syntactic, local reasoning about ordinary numeric inputs, not a proof
of transaction correctness. It does not infer validation performed by callers,
helper functions, decorators or type contracts. Loops, try/with and match paths
are treated conservatively and may need manual review even when a developer can
show a valid check. It does not establish finiteness, currency validity, overdraft
policy, authorization, idempotency or atomicity. Absence of a finding is not an
approval. The message explicitly calls for reviewing callers and complex paths.

`decimal-from-inexact-float` reports a low-severity review advisory for a direct
standard-library `Decimal` constructor whose float literal has a different exact
value from its displayed decimal string, such as `Decimal(0.1)`. String/integer
inputs and exactly representable literals such as `0.5` are not reported. Explicit
`Decimal.from_float` is left alone. Common module-level imports and aliases are
recognized; uncertain or shadowed names are suppressed conservatively. Dynamic
rebinding and computed/interprocedural conversions are outside the rule.

## Try the source-only examples

The files in [examples/financial](../examples/financial) are made-up development
examples, not independent evaluation data:

```python
from agentaudit.financial_reviewer import review_financial

for name in ("unchecked", "guarded"):
    result = review_financial(f"examples/financial/{name}.py")
    print(name, result.status, [(f.rule_id, f.line) for f in result.findings])
```

Run with `PYTHONPATH=src` from the repository root. The unchecked example reports
the debit at line 5 and Decimal conversion at line 9; the guarded example reports
neither rule. Only the source is read.

## Integration and experimental boundary

`security_agent(...)` enables these checks before its AI call. The default
LangGraph handlers also enable them with `use_ai=False`. From Python, call
`review_security(path, financial=True)` for the three static tool results.

For compatibility with the fixed scanner comparison and agent study,
`review_security(path)` defaults to the original Bandit/Semgrep pair. Their rule
pack and comparison tool sets are unchanged. The agent baseline's predefined
static pack remains that measured native configuration.

These financial checks were implemented **after** the recorded 20-file scanner
and agent studies. Their development tests and examples demonstrate their defined
behavior; no independent financial accuracy benchmark is claimed. The versioned
study data still describes its original application/input hashes. Reproduce that
study with its recorded source version; a current-code resume intentionally
refuses changed application hashes.
