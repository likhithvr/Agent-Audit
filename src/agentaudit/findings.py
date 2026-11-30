from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

Reviewer = Literal["security", "maintainability", "testing", "performance"]
Severity = Literal["low", "medium", "high", "critical"]

# text that cannot be empty or only spaces
Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]


class Finding(BaseModel):
    #one problem reported by a tool or by the AI step

    #unknown field names are rejected so a spelling mistake cannot go unnoticed.
    #objects are read-only: to change one, create a new one with all its values
    model_config = ConfigDict(extra="forbid", frozen=True)

    reviewer: Reviewer
    tool: Text                          # "bandit", "semgrep", "coverage", ...
    rule_id: Text                       # the tool's own ID, unchanged
    severity: Severity
    message: Text
    file: Text                          # path of the reviewed file
    category: str | None = None         # matches the same problem across tools
    line: int | None = Field(None, ge=1)    # empty when it is about a whole file
    end_line: int | None = Field(None, ge=1)
    evidence: str | None = None         # code or measurement that supports it
    raw_severity: str | None = None
    raw: dict | None = None             # the tool's original output
    source: Literal["tool", "ai"] = "tool"
    ai_note: str | None = None          # AI comment, such as why it doubts a finding
    likely_false_positive: bool = False  # the AI doubts this tool finding

    @model_validator(mode="after")
    def lines_are_in_order(self):
        if self.line and self.end_line and self.end_line < self.line:
            raise ValueError("end_line cannot be before line")
        return self


class ReviewResult(BaseModel):
    #what one reviewer got from one tool, including whether it finished

    model_config = ConfigDict(extra="forbid", frozen=True)

    reviewer: Reviewer
    tool: Text
    status: Literal["completed", "failed"]
    file: str | None = None             # the file that was reviewed
    findings: tuple[Finding, ...] = ()  # pass them all when creating the result
    error: str | None = None
    elapsed_seconds: float | None = Field(None, ge=0)

    @model_validator(mode="after")
    def failures_never_look_clean(self):
        if self.status == "failed" and not (self.error or "").strip():
            raise ValueError("a failed review needs an error message")
        if self.status == "completed" and self.error:
            raise ValueError("a completed review cannot have an error")
        for finding in self.findings:
            if finding.reviewer != self.reviewer or finding.tool != self.tool:
                raise ValueError("findings must come from the same reviewer and tool as the result")
        return self
