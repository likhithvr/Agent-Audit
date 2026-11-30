from agentaudit.findings import Finding, ReviewResult
from agentaudit.review_aggregator import aggregate_reviews, format_report, export_report_json
import json
from datetime import datetime, timezone


def test_aggregator_combines_and_sorts_findings():

    #simulating finding from the Test Reviewer
    testing_finding = Finding(
        reviewer="testing",
        tool="coverage",
        rule_id="COVERAGE_GAP",
        severity="medium",
        message="Some code paths are not tested.",
        file="banking.py",
    )

    #simulating finding from the Security Reviewer
    security_finding = Finding(
        reviewer="security",
        tool="bandit",
        rule_id="B602",
        severity="critical",
        message="Unsafe shell execution.",
        file="script.py",
    )

    results = [
        ReviewResult(
            reviewer="testing",
            tool="coverage",
            status="completed",
            findings=(testing_finding,),
        ),
        ReviewResult(
            reviewer="security",
            tool="bandit",
            status="completed",
            findings=(security_finding,),
        ),
    ]

    report = aggregate_reviews(results)

    assert report["total_findings"] == 2

    #critical issues should appear before medium issues
    assert report["findings"][0].severity == "critical"
    assert report["findings"][1].severity == "medium"

    #neither tool failed
    assert report["failed_tools"] == []

def test_aggregator_tracks_severity_and_failed_tools():

    security_finding = Finding(
        reviewer="security",
        tool="bandit",
        rule_id="B602",
        severity="high",
        message="Potential command injection.",
        file="script.py",
    )

    successful_result = ReviewResult(
        reviewer="security",
        tool="bandit",
        status="completed",
        findings=(security_finding,),
    )

    failed_result = ReviewResult(
        reviewer="maintainability",
        tool="radon",
        status="failed",
        error="Timeout during analysis",
    )

    report = aggregate_reviews([
        successful_result,
        failed_result,
    ])

    #valid security finding is preserved
    assert report["total_findings"] == 1
    assert report["findings"][0].rule_id == "B602"

    #findings are counted by severity
    assert report["severity_counts"] == {
        "critical": 0,
        "high": 1,
        "medium": 0,
        "low": 0,
    }

    #failed tool is reported separately
    assert len(report["failed_tools"]) == 1
    assert report["failed_tools"][0]["tool"] == "radon"
    assert report["failed_tools"][0]["error"] == "Timeout during analysis"
    assert report["failed_tools"][0]["error"] == "Timeout during analysis"
    assert report["failed_tools"][0]["file"] is None


def test_aggregator_tracks_ai_and_tool_findings():

    tool_finding = Finding(
        reviewer="security",
        tool="bandit",
        rule_id="B602",
        severity="high",
        message="Potential command injection.",
        file="script.py",
        source="tool",
    )

    ai_finding = Finding(
        reviewer="security",
        tool="llm",
        rule_id="AI_SECURITY_001",
        severity="high",
        message="Negative transfer amounts are not validated.",
        file="banking.py",
        line=4,
        source="ai",
    )

    results = [
        ReviewResult(
            reviewer="security",
            tool="bandit",
            status="completed",
            findings=(tool_finding,),
        ),
        ReviewResult(
            reviewer="security",
            tool="llm",
            status="completed",
            findings=(ai_finding,),
        ),
    ]

    report = aggregate_reviews(results)

    assert report["total_findings"] == 2
    assert report["source_counts"] == {
        "tool": 1,
        "ai": 1,
    }

    #both original findings must be preserved
    assert tool_finding in report["findings"]
    assert ai_finding in report["findings"]


def test_aggregator_formats_report(tmp_path):

    #creating a real source file so evidence can be verified
    source = tmp_path / "script.py"

    source.write_text(
        "# Example source\n" * 10
        + "def run_command(command):\n"
        + "    subprocess.run(command, shell=True)\n"
    )

    finding = Finding(
        reviewer="security",
        tool="bandit",
        rule_id="B602",
        severity="high",
        message="Potential command injection.",
        file="script.py",
        line=12,
        source="tool",
        evidence="12: subprocess.run(command, shell=True)",
        ai_note="Check whether command input is user-controlled.",
    )

    successful_result = ReviewResult(
        reviewer="security",
        tool="bandit",
        status="completed",
        findings=(finding,),
    )

    failed_result = ReviewResult(
        reviewer="maintainability",
        tool="ruff",
        status="failed",
        error="Ruff timed out",
    )

    report = aggregate_reviews(
    [successful_result, failed_result],
    reviewed_target=str(tmp_path),
)

    text = format_report(report)

    #verifying summary
    assert "Total findings: 1" in text
    assert "High=1" in text
    assert "Tool=1" in text

    #verifying finding information
    assert "Potential command injection." in text
    assert "script.py:12" in text
    assert "Source: tool" in text
    assert "subprocess.run(command, shell=True)" in text

    #verifying AI annotation is preserved
    assert "Check whether command input is user-controlled." in text

    #verifying failures aren't hidden
    assert "Ruff timed out" in text

def test_report_preserves_ai_and_tool_findings():

    tool_finding = Finding(
        reviewer="security",
        tool="bandit",
        rule_id="B602",
        severity="high",
        message="Potential command injection.",
        file="script.py",
        source="tool",
    )

    ai_finding = Finding(
        reviewer="testing",
        tool="llm",
        rule_id="MISSING_TEST",
        severity="medium",
        message="Negative withdrawals lack a test.",
        file="banking.py",
        line=4,
        source="ai",
        evidence="if amount < 0:",
    )

    results = [
        ReviewResult(
            reviewer="security",
            tool="bandit",
            status="completed",
            findings=(tool_finding,),
        ),
        ReviewResult(
            reviewer="testing",
            tool="llm",
            status="completed",
            findings=(ai_finding,),
        ),
    ]

    report = aggregate_reviews(results)
    text = format_report(report)

    #both of the findings must be preserved
    assert report["total_findings"] == 2
    assert tool_finding in report["findings"]
    assert ai_finding in report["findings"]

    #sources must be counted correctly
    assert report["source_counts"] == {
        "tool": 1,
        "ai": 1,
    }

    #both of the findings should appear in the final report
    assert "Potential command injection." in text
    assert "Negative withdrawals lack a test." in text

    #their origins should remain distinguishable
    assert "Source: tool" in text
    assert "Source: ai" in text
    assert "banking.py:4" in text

def test_aggregator_reports_review_completeness():

    completed = ReviewResult(
        reviewer="security",
        tool="bandit",
        status="completed",
    )

    failed = ReviewResult(
        reviewer="maintainability",
        tool="ruff",
        status="failed",
        error="Ruff timed out",
    )

    assert aggregate_reviews([completed])["review_status"] == "complete"

    assert aggregate_reviews([completed, failed])["review_status"] == "partial"

    assert aggregate_reviews([failed])["review_status"] == "failed"

    assert aggregate_reviews([])["review_status"] == "not_run"


def test_aggregator_detects_tools_that_did_not_run():

    bandit_result = ReviewResult(
        reviewer="security",
        tool="bandit",
        status="completed",
    )

    expected_tools = [
        ("security", "bandit"),
        ("security", "semgrep"),
        ("maintainability", "ruff"),
    ]

    report = aggregate_reviews(
        [bandit_result],
        expected_tools=expected_tools,
    )

    assert report["tool_statuses"] == [
        {
            "reviewer": "security",
            "tool": "bandit",
            "status": "completed",
        },
        {
            "reviewer": "security",
            "tool": "semgrep",
            "status": "not_run",
        },
        {
            "reviewer": "maintainability",
            "tool": "ruff",
            "status": "not_run",
        },
    ]

    #one completed tool does not mean the entire review completed
    assert report["review_status"] == "partial"


def test_report_displays_all_tool_statuses():

    completed = ReviewResult(
        reviewer="security",
        tool="bandit",
        status="completed",
    )

    failed = ReviewResult(
        reviewer="maintainability",
        tool="ruff",
        status="failed",
        error="Ruff timed out",
    )

    report = aggregate_reviews(
        [completed, failed],
        expected_tools=[
            ("security", "bandit"),
            ("security", "semgrep"),
            ("maintainability", "ruff"),
            ("testing", "pytest"),
            ("testing", "coverage"),
        ],
    )

    text = format_report(report)

    assert "Review status: PARTIAL" in text
    assert "security/bandit: completed" in text
    assert "security/semgrep: not_run" in text
    assert "maintainability/ruff: failed" in text
    assert "testing/pytest: not_run" in text
    assert "testing/coverage: not_run" in text

    #the original error message must also be visible
    assert "Ruff timed out" in text


def test_report_redacts_secrets():

    finding = Finding(
        reviewer="security",
        tool="bandit",
        rule_id="B105",
        severity="high",
        message="Possible hardcoded password: 'hunter2'",
        file="config.py",
        line=3,
        evidence='3: password = "hunter2"\n4: api_key = "abc123"',
        ai_note="Authorization: Bearer secretToken123",
    )

    result = ReviewResult(
        reviewer="security",
        tool="bandit",
        status="completed",
        findings=(finding,),
    )

    report = aggregate_reviews([result])
    text = format_report(report)

    #secret values must not appear
    assert "hunter2" not in text
    assert "abc123" not in text
    assert "secretToken123" not in text

    #the report should still explain the problem
    assert "Possible hardcoded password" in text
    assert "[REDACTED]" in text
    assert "config.py:3" in text

    #the original finding remains unchanged
    assert "hunter2" in finding.message


def test_aggregator_groups_related_findings():

    bandit_finding = Finding(
        reviewer="security",
        tool="bandit",
        rule_id="B602",
        severity="high",
        message="Potential shell injection.",
        file="payment.py",
        line=42,
        category="command-injection",
    )

    semgrep_finding = Finding(
        reviewer="security",
        tool="semgrep",
        rule_id="python-shell-injection",
        severity="critical",
        message="Unsafe shell execution.",
        file="payment.py",
        line=42,
        category="command-injection",
    )

    results = [
        ReviewResult(
            reviewer="security",
            tool="bandit",
            status="completed",
            findings=(bandit_finding,),
        ),
        ReviewResult(
            reviewer="security",
            tool="semgrep",
            status="completed",
            findings=(semgrep_finding,),
        ),
    ]

    report = aggregate_reviews(results)

    #both original findings must remain available
    assert report["total_findings"] == 2
    assert len(report["findings"]) == 2

    #but they represent one grouped issue
    assert len(report["groups"]) == 1

    group = report["groups"][0]

    assert group["severity"] == "critical"
    assert len(group["reported_by"]) == 2

    #each source keeps its own rule and severity
    assert bandit_finding in group["reported_by"]
    assert semgrep_finding in group["reported_by"]

    assert {f.severity for f in group["reported_by"]} == {
        "high",
        "critical",
    }

def test_report_displays_grouped_findings():

    bandit_finding = Finding(
        reviewer="security",
        tool="bandit",
        rule_id="B602",
        severity="high",
        message="Potential shell injection.",
        file="payment.py",
        line=42,
        category="command-injection",
    )

    semgrep_finding = Finding(
        reviewer="security",
        tool="semgrep",
        rule_id="python-shell-injection",
        severity="critical",
        message="Unsafe shell execution.",
        file="payment.py",
        line=42,
        category="command-injection",
    )

    results = [
        ReviewResult(
            reviewer="security",
            tool="bandit",
            status="completed",
            findings=(bandit_finding,),
        ),
        ReviewResult(
            reviewer="security",
            tool="semgrep",
            status="completed",
            findings=(semgrep_finding,),
        ),
    ]

    report = aggregate_reviews(results)
    text = format_report(report)

    #two original findings, but one grouped issue
    assert report["total_findings"] == 2
    assert len(report["groups"]) == 1

    #heading uses the highest severity
    assert "1. [CRITICAL] Unsafe shell execution." in text

    #both reporting sources appear
    assert "Reported by:" in text
    assert "Tool: bandit" in text
    assert "Tool: semgrep" in text

    #each source retains its original rule and severity
    assert "Rule: B602" in text
    assert "Rule: python-shell-injection" in text
    assert "Severity: HIGH" in text
    assert "Severity: CRITICAL" in text

    #issue is displayed only once
    assert text.count("   Reported by:") == 1

    assert "Total findings: 2" in text
    assert "Grouped issues: 1" in text


def test_aggregator_reports_severity_disagreements():

    bandit_finding = Finding(
        reviewer="security",
        tool="bandit",
        rule_id="B602",
        severity="high",
        message="Potential shell injection.",
        file="payment.py",
        line=42,
        category="command-injection",
    )

    semgrep_finding = Finding(
        reviewer="security",
        tool="semgrep",
        rule_id="shell-injection",
        severity="critical",
        message="Unsafe shell execution.",
        file="payment.py",
        line=42,
        category="command-injection",
    )

    results = [
        ReviewResult(
            reviewer="security",
            tool="bandit",
            status="completed",
            findings=(bandit_finding,),
        ),
        ReviewResult(
            reviewer="security",
            tool="semgrep",
            status="completed",
            findings=(semgrep_finding,),
        ),
    ]

    report = aggregate_reviews(results)
    text = format_report(report)

    assert len(report["groups"]) == 1
    assert len(report["disagreements"]) == 1

    disagreement = report["disagreements"][0]

    assert disagreement["type"] == "severity"
    assert disagreement["file"] == "payment.py"
    assert disagreement["line"] == 42

    assert "Severity disagreement at payment.py:42" in text
    assert "bandit=high" in text
    assert "semgrep=critical" in text

    #verifying that agreement produces no disagreement
    same_severity = semgrep_finding.model_copy(
        update={"severity": "high"}
    )

    agreed_results = [
        results[0],
        ReviewResult(
            reviewer="security",
            tool="semgrep",
            status="completed",
            findings=(same_severity,),
        ),
    ]

    agreed_report = aggregate_reviews(agreed_results)
    agreed_text = format_report(agreed_report)

    assert agreed_report["disagreements"] == []
    assert "Disagreements:\n- None" in agreed_text


def test_aggregator_includes_review_metadata():

    result = ReviewResult(
        reviewer="security",
        tool="bandit",
        status="completed",
    )

    report = aggregate_reviews(
        [result],
        reviewed_target="src/payments.py",
        commit_sha="abc1234",
        run_time="2026-11-29T20:30:00-05:00",
    )

    #verifying the structured metadata
    assert report["metadata"]["target"] == "src/payments.py"
    assert report["metadata"]["commit"] == "abc1234"
    assert report["metadata"]["run_time"] == "2026-11-29T20:30:00-05:00"
    assert report["metadata"]["decision"] == "waiting for human review"

    #verifying that metadata appears in the report
    text = format_report(report)

    assert "Reviewed: src/payments.py" in text
    assert "Commit: abc1234" in text
    assert "Run time: 2026-11-29T20:30:00-05:00" in text
    assert "Decision: waiting for human review" in text


def test_aggregator_exports_redacted_json():

    finding = Finding(
        reviewer="security",
        tool="bandit",
        rule_id="B105",
        severity="high",
        message="Possible hardcoded password: 'hunter2'",
        file="config.py",
        line=3,
        evidence='3: password = "hunter2"',
        raw={"original_value": "hunter2"},
    )

    result = ReviewResult(
        reviewer="security",
        tool="bandit",
        status="completed",
        findings=(finding,),
    )

    report = aggregate_reviews([result])

    #exporting and parse the JSON
    json_text = export_report_json(report)
    exported = json.loads(json_text)

    #the report should retain its useful information
    assert exported["total_findings"] == 1
    assert exported["findings"][0]["rule_id"] == "B105"
    assert exported["findings"][0]["source"] == "tool"

    #sensitive values must not appear
    assert "hunter2" not in json_text
    assert "[REDACTED]" in json_text

    #raw scanner data must not be exported
    assert "raw" not in exported["findings"]

    #original findings remain unchanged internally
    assert "hunter2" in finding.message


def test_aggregator_reports_ai_false_positive():

    finding = Finding(
        reviewer="security",
        tool="bandit",
        rule_id="B602",
        severity="high",
        message="Potential shell injection.",
        file="payment.py",
        line=42,
        category="command-injection",
    )

    #simulating the AI annotating the original tool finding
    doubted = finding.model_copy(
        update={
            "likely_false_positive": True,
            "ai_note": "The command uses a fixed string.",
        }
    )

    result = ReviewResult(
        reviewer="security",
        tool="bandit",
        status="completed",
        findings=(doubted,),
    )

    report = aggregate_reviews([result])
    text = format_report(report)

    assert len(report["disagreements"]) == 1
    assert report["disagreements"][0]["type"] == "likely_false_positive"

    assert "Likely false positive at payment.py:42" in text
    assert "bandit" in text
    assert "B602" in text
    assert "The command uses a fixed string." in text

    #the original tool finding is still preserved
    assert report["total_findings"] == 1
    assert report["findings"][0].source == "tool"

def test_aggregator_hides_secrets_in_all_outputs():

    secret = "fake-db-secret-789"
    url_password = "fake-url-password-456"

    finding = Finding(
        reviewer="security",
        tool="bandit",
        rule_id="B105",
        severity="high",
        message=f"DATABASE_PASSWORD={secret}",
        file="config.py",
        line=12,
        evidence=(
            f'12: DATABASE_PASSWORD = "{secret}"\n'
            f'13: url = "postgres://user:{url_password}@localhost/db"'
        ),
        raw={"secret_value": secret},
    )

    failed_result = ReviewResult(
        reviewer="maintainability",
        tool="ruff",
        status="failed",
        error=f"Failed with DATABASE_PASSWORD={secret}",
    )

    report = aggregate_reviews([
        ReviewResult(
            reviewer="security",
            tool="bandit",
            status="completed",
            findings=(finding,),
        ),
        failed_result,
    ])

    text = format_report(report)
    json_output = export_report_json(report)

    #neither output should reveal either secret
    for output in (text, json_output):
        assert secret not in output
        assert url_password not in output

    #useful information should remain visible
    assert "B105" in text
    assert "config.py:12" in text


def test_aggregator_groups_overlapping_line_ranges():

    bandit = Finding(
        reviewer="security",
        tool="bandit",
        rule_id="B602",
        severity="high",
        message="Potential shell injection.",
        file="payment.py",
        line=10,
        end_line=12,
        category="command-injection",
    )

    semgrep = Finding(
        reviewer="security",
        tool="semgrep",
        rule_id="shell-injection",
        severity="critical",
        message="Unsafe shell execution.",
        file="payment.py",
        line=11,
        end_line=11,
        category="command-injection",
    )

    #separate issue of the same category
    another_issue = Finding(
        reviewer="security",
        tool="bandit",
        rule_id="B602",
        severity="high",
        message="Another unsafe command.",
        file="payment.py",
        line=15,
        category="command-injection",
    )

    results = [
        ReviewResult(
            reviewer="security",
            tool="bandit",
            status="completed",
            findings=(bandit, another_issue),
        ),
        ReviewResult(
            reviewer="security",
            tool="semgrep",
            status="completed",
            findings=(semgrep,),
        ),
    ]

    report = aggregate_reviews(results)

    #three original findings must be preserved
    assert report["total_findings"] == 3

    #but they represent two issues
    assert len(report["groups"]) == 2

    first_group = report["groups"][0]

    assert len(first_group["reported_by"]) == 2
    assert bandit in first_group["reported_by"]
    assert semgrep in first_group["reported_by"]
    assert first_group["severity"] == "critical"

    #unrelated issue must remain separate
    assert len(report["groups"][1]["reported_by"]) == 1
    assert another_issue in report["groups"][1]["reported_by"]


def test_report_rejects_fake_source_evidence(tmp_path):
    #creating a real source file
    source = tmp_path / "payment.py"
    source.write_text(
        "def charge():\n"
        "    return 42\n"
    )

    #simulating an AI finding that quotes nonexistent code
    fake_finding = Finding(
        reviewer="security",
        tool="llm",
        source="ai",
        rule_id="AI_SECURITY_001",
        severity="high",
        message="Potential command injection.",
        file=str(source),
        line=2,
        evidence="2: subprocess.run(user_input, shell=True)",
    )

    result = ReviewResult(
        reviewer="security",
        tool="llm",
        status="completed",
        findings=(fake_finding,),
    )

    report = aggregate_reviews(
        [result],
        reviewed_target=str(tmp_path),
    )

    text = format_report(report)

    #fake source code must not be displayed as evidence
    assert "subprocess.run(user_input, shell=True)" not in text

    #report must explain that the evidence was unverified
    assert "unverified" in text.lower()


def test_json_export_rejects_fake_source_evidence(tmp_path):
    #creating a real source file
    source = tmp_path / "payment.py"
    source.write_text(
        "def charge():\n"
        "    return 42\n"
    )

    #creating an AI finding with fabricated evidence
    fake_finding = Finding(
        reviewer="security",
        tool="llm",
        source="ai",
        rule_id="AI_SECURITY_001",
        severity="high",
        message="Potential command injection.",
        file=str(source),
        line=2,
        evidence="2: subprocess.run(user_input, shell=True)",
    )

    result = ReviewResult(
        reviewer="security",
        tool="llm",
        status="completed",
        findings=(fake_finding,),
    )

    report = aggregate_reviews(
        [result],
        reviewed_target=str(tmp_path),
    )

    #exporting the report as JSON
    json_text = export_report_json(report)
    exported = json.loads(json_text)

    #fabricated code must not appear anywhere in the export
    assert "subprocess.run(user_input, shell=True)" not in json_text

    #both representations of the finding must flag the evidence
    assert "unverified" in exported["findings"][0]["evidence"].lower()

    assert "unverified" in (
        exported["groups"][0]["reported_by"][0]["evidence"].lower()
    )

    #original issue should still be preserved
    assert exported["total_findings"] == 1
    assert exported["findings"][0]["rule_id"] == "AI_SECURITY_001"


def test_json_export_preserves_real_source_evidence(tmp_path):
    #createing a real source file
    source = tmp_path / "payment.py"
    source.write_text(
        "def charge():\n"
        "    return 42\n"
    )

    finding = Finding(
        reviewer="security",
        tool="llm",
        source="ai",
        rule_id="AI_SECURITY_001",
        severity="medium",
        message="Example finding with valid evidence.",
        file="payment.py",
        line=2,
        evidence="2: return 42",
    )

    result = ReviewResult(
        reviewer="security",
        tool="llm",
        status="completed",
        findings=(finding,),
    )

    report = aggregate_reviews(
        [result],
        reviewed_target=str(tmp_path),
    )

    exported = json.loads(export_report_json(report))

    #genuine evidence should remain available
    assert exported["findings"][0]["evidence"] == "2: return 42"

    #grouped representation must preserve it too
    assert (
        exported["groups"][0]["reported_by"][0]["evidence"]
        == "2: return 42"
    )


def test_reports_hide_absolute_file_paths(tmp_path):
    # creating a sample project
    project = tmp_path / "sample_project"
    project.mkdir()

    source = project / "payments.py"
    source.write_text(
        "def charge():\n"
        "    return 42\n"
    )

    #creating a finding with an absolute file path
    finding = Finding(
        reviewer="security",
        tool="bandit",
        rule_id="B602",
        severity="high",
        message="Example security finding.",
        file=str(source),
        line=2,
        evidence="2: return 42",
    )

    result = ReviewResult(
        reviewer="security",
        tool="bandit",
        status="completed",
        file=str(source),
        findings=(finding,),
    )

    report = aggregate_reviews(
        [result],
        reviewed_target=str(project),
    )

    text = format_report(report)
    json_text = export_report_json(report)
    exported = json.loads(json_text)

    #neither report should expose local absolute paths
    assert str(tmp_path) not in text
    assert str(tmp_path) not in json_text

    #relative filename must remain visible
    assert "payments.py:2" in text
    assert exported["findings"][0]["file"] == "payments.py"
    assert exported["groups"][0]["file"] == "payments.py"

    #reviewed project should have a readable name
    assert exported["metadata"]["target"] == "sample_project"

    #genuine evidence should remain available
    assert exported["findings"][0]["evidence"] == "2: return 42"

    #original data remains unchanged internally
    assert report["findings"][0].file == str(source)


def test_aggregator_handles_datetime_run_time():
    #simulating a datetime supplied by the orchestrator
    run_time = datetime(
        2026, 11, 30, 14, 45,
        tzinfo=timezone.utc,
    )

    result = ReviewResult(
        reviewer="security",
        tool="bandit",
        status="completed",
        findings=(),
    )

    report = aggregate_reviews(
        [result],
        run_time=run_time,
    )

    #both report formats must handle the datetime
    text = format_report(report)
    json_text = export_report_json(report)

    exported = json.loads(json_text)

    expected = "2026-11-30T14:45:00+00:00"

    #dates should be readable and consistent
    assert expected in text
    assert exported["metadata"]["run_time"] == expected


def test_failed_review_identifies_target_file(tmp_path):
    #creating a real file to review
    source = tmp_path / "payments.py"
    source.write_text(
        "def charge():\n"
        "    return 42\n"
    )

    #simulating a reviewer failing without recording its file
    failed_result = ReviewResult(
        reviewer="maintainability",
        tool="ruff",
        status="failed",
        error="Ruff timed out",
        file=None,
    )

    report = aggregate_reviews(
        [failed_result],
        reviewed_target=str(source),
    )

    text = format_report(report)
    exported = json.loads(export_report_json(report))

    #readable report must identify the failed target
    assert "- maintainability/ruff (payments.py): Ruff timed out" in text
    assert "Ruff timed out" in text

    #structured output must identify it too
    assert exported["failed_tools"][0]["file"] == "payments.py"

    #failure must remain correctly classified
    assert exported["failed_tools"][0]["tool"] == "ruff"
    assert exported["failed_tools"][0]["error"] == "Ruff timed out"

