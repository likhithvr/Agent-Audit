import json

import pytest

from agentaudit import agent_evaluation as evaluation
from agentaudit.findings import Finding, ReviewResult
from agentaudit.gemini_runner import ModelAnswer

POISON = "raise AssertionError('these source files must never be executed')\n"
CODE = POISON + "def parse(text):\n    return eval(text)\n"


@pytest.fixture
def corpus(tmp_path, monkeypatch):
    root = tmp_path / "cases"
    root.mkdir()
    (root / "SYNTHETIC").write_text("synthetic; unsafe to execute\n")
    (root / "a.py").write_text(CODE)
    (root / "b.py").write_text(POISON + "def parse(text):\n    return text\n")
    (root / "labels.json").write_text(json.dumps({"files": {
        "a.py": [{"id": "seed", "category": "code-injection", "start": 3, "end": 3,
                  "note": "GOLD-ONLY-NOTE-782"}], "b.py": []}}))
    scans = []

    def collect(path):
        scans.append(path.name)
        findings = []
        if path.name == "a.py":
            findings = [Finding(
                reviewer="security", tool="bandit", rule_id="B307", severity="high",
                file=str(path), line=3, evidence="return eval(text)", category="code-injection",
                message="Untrusted evaluation", raw={"omitted": True})]
        return [ReviewResult(
            reviewer="security", tool="bandit", status="completed",
            file=str(path), findings=findings)]

    def refuse(*args, **kwargs):
        raise AssertionError("tests must not call a real provider")

    monkeypatch.setattr(evaluation, "collect_tools", collect)
    monkeypatch.setattr(evaluation, "ask_gemini", refuse)
    monkeypatch.setattr(evaluation, "setting", lambda name: "stand-in" if name == "GEMINI_MODEL" else None)
    return root, tmp_path / "study", scans


def provider(*, replies=()):
    sent, queue = [], list(replies)

    def ask(instructions, request, *, max_output_tokens):
        assert "GOLD-ONLY-NOTE-782" not in instructions + request
        assert "intentionally NOT run" in instructions
        sent.append((instructions, request, max_output_tokens))
        reply = queue.pop(0) if queue else '{"findings": []}'
        if isinstance(reply, Exception):
            raise reply
        return ModelAnswer(reply, "stand-in", 100, 10)

    return ask, sent


def run(corpus, **kwargs):
    root, state, _ = corpus
    return evaluation.evaluate(root, state, **{"interval": 0, **kwargs})


def test_repeats_use_independent_responses_and_frozen_shared_static_results(corpus):
    ask, sent = provider()

    report = run(corpus, ask=ask)

    assert report["status"] == "complete"
    assert report["finished_trials"] == report["planned_trials"] == 12
    assert report["response_count"] == len(sent) == 30
    assert corpus[2] == ["a.py", "b.py"]
    assert [entry[2] for entry in sent].count(4096) == 6
    assert [entry[2] for entry in sent].count(1024) == 24
    assert report["known_input_tokens"] == 3000
    assert report["known_output_tokens"] == 300
    assert report["total_usage_complete"] is True and report["currency_spend"] is None
    for mode in ("single", "four"):
        assert report["modes"][mode]["complete_repeats"] == 3
        for repeat in report["modes"][mode]["repeats"]:
            assert repeat["tools_and_ai"]["true_positives"] == 1
            assert repeat["tools_and_ai"]["false_positive_candidates"] == 0
            assert repeat["tools_and_ai"]["false_negatives"] == 0
            assert repeat["ai_only"]["false_negatives"] == 1
            assert repeat["ai_only"]["provisional_metrics"]["f1"] == 0
    first = evaluation.read_record(corpus[1] / "trials/r001-c0001-single.json")
    assert first["results"][0]["findings"][0].get("raw") is None


def test_complete_resume_makes_no_new_calls_and_preserves_original_latencies(corpus):
    ask, sent = provider()
    first = run(corpus, runs=1, ask=ask)
    second = run(corpus, runs=1, ask=ask, resume=True)

    assert len(sent) == 10 and corpus[2] == ["a.py", "b.py"]
    assert second == first


def test_mid_specialist_pause_reuses_prior_responses_without_repeating_calls(corpus):
    ask, sent = provider()
    first = run(corpus, runs=1, ask=ask, max_new_requests=2)

    assert first["status"] == "partial"
    assert first["finished_trials"] == 1 and first["response_count"] == 2
    assert first["service_failure_attempts"] == []
    assert "limit" in first["pause_reason"]

    second = run(corpus, runs=1, ask=ask, resume=True)

    assert len(sent) == second["response_count"] == 10
    assert second["status"] == "complete" and second["finished_trials"] == 4
    assert second["modes"]["four"]["median_model_request_seconds"] > 0


def test_failed_service_pauses_then_resume_retains_failed_attempt_evidence(corpus):
    ask, sent = provider(replies=['{"findings": []}', RuntimeError("quota unavailable")])
    first = run(corpus, runs=1, ask=ask)

    assert first["finished_trials"] == 1 and len(sent) == 2
    assert first["response_count"] == 1 and len(first["service_failure_attempts"]) == 1
    assert first["total_usage_complete"] is False
    failed_record = first["service_failure_attempts"][0]

    second = run(corpus, runs=1, ask=ask, resume=True)

    assert second["status"] == "complete" and len(sent) == 11
    assert second["response_count"] == 10
    assert second["service_failure_attempts"] == [failed_record]
    assert second["total_usage_complete"] is False
    assert second["failed_service_seconds"] == failed_record["seconds"]


def test_zero_request_budget_and_cli_keep_a_resumable_partial_study(corpus):
    root, state, scans = corpus

    result = evaluation.main([str(root), "--state", str(state), "--runs", "1",
                              "--interval", "0", "--max-new-requests", "0"])

    assert result == 1 and scans == ["a.py"]
    saved = evaluation.read_record(state / "summary.json")
    assert saved["finished_trials"] == saved["response_count"] == 0


def test_json_retry_is_saved_and_does_not_disappear_on_resume(corpus):
    ask, sent = provider(replies=["bad JSON"])
    first = run(corpus, runs=1, ask=ask)
    second = run(corpus, runs=1, ask=ask, resume=True)

    assert first == second and len(sent) == 11
    assert first["known_input_tokens"] == 1100
    assert first["modes"]["single"]["repeats"][0]["logical_requests"] == 3
    assert [entry[2] for entry in sent[:2]] == [4096, 4096]


def test_invalid_ai_trial_stays_failed_instead_of_rerunning_until_it_passes(corpus):
    ask, sent = provider(replies=["bad", "bad"])
    first = run(corpus, runs=1, ask=ask)
    second = run(corpus, runs=1, ask=ask, resume=True)

    assert first == second and len(sent) == 11
    assert first["status"] == "partial" and first["finished_trials"] == 4
    assert first["modes"]["single"]["repeats"][0]["tools_and_ai"]["failed_results"] == 4


@pytest.mark.parametrize("change", ["input", "settings", "manifest"])
def test_resume_refuses_changed_inputs_settings_or_saved_state_before_calls(corpus, change):
    ask, sent = provider()
    run(corpus, runs=1, ask=ask, max_new_requests=1)
    options = {}
    if change == "input":
        (corpus[0] / "a.py").write_text(CODE + "# changed\n")
    elif change == "settings":
        options["output_token_limit"] = 2048
    else:
        (corpus[1] / "manifest.json").write_text("{}")

    with pytest.raises(ValueError):
        run(corpus, runs=1, ask=ask, resume=True, **options)

    assert len(sent) == 1


def test_corrupt_request_cache_is_fatal_even_inside_an_ai_step(corpus):
    ask, sent = provider()
    run(corpus, runs=1, ask=ask, max_new_requests=2)
    path = corpus[1] / "requests/r001-c0001-four-01.json"
    wrapped = json.loads(path.read_text())
    wrapped["payload"]["answer"]["text"] = "corrupted"
    path.write_text(json.dumps(wrapped))

    with pytest.raises(ValueError, match="saved record"):
        run(corpus, runs=1, ask=ask, resume=True)

    assert len(sent) == 2


def test_changed_prompt_cache_is_refused_even_with_a_valid_checksum(corpus):
    ask, sent = provider()
    run(corpus, runs=1, ask=ask, max_new_requests=2)
    path = corpus[1] / "requests/r001-c0001-four-01.json"
    saved = evaluation.read_record(path)
    saved["prompt_sha256"] = "wrong"
    evaluation.save_record(path, saved, replace=True)

    with pytest.raises(ValueError, match="saved prompt differs"):
        run(corpus, runs=1, ask=ask, resume=True)

    assert len(sent) == 2


def test_source_change_during_a_model_call_blocks_finalization(corpus):
    ask, _ = provider()
    changed = False

    def changing(*args, **kwargs):
        nonlocal changed
        if not changed:
            changed = True
            (corpus[0] / "a.py").write_text(CODE + "# edited while reviewing\n")
        return ask(*args, **kwargs)

    with pytest.raises(ValueError, match="changed during"):
        run(corpus, runs=1, ask=changing)

    assert not (corpus[1] / "summary.json").exists()


def test_unsafe_unmarked_or_external_sources_are_refused_before_scanning(corpus, tmp_path):
    (corpus[0] / "SYNTHETIC").unlink()
    with pytest.raises(RuntimeError, match="SYNTHETIC"):
        run(corpus, runs=1)
    assert corpus[2] == [] and not corpus[1].exists()
    (corpus[0] / "SYNTHETIC").touch()
    (corpus[0] / "a.py").unlink()
    external = tmp_path / "outside.py"
    external.write_text(CODE)
    (corpus[0] / "a.py").symlink_to(external)
    with pytest.raises(ValueError, match="inside"):
        run(corpus, runs=1)
    assert corpus[2] == []


def test_unlabeled_domains_stay_unscored_and_unmatched_security_is_provisional(corpus):
    file = str(corpus[0] / "a.py")
    findings = [Finding(
        reviewer=reviewer, tool="llm", source="ai", rule_id=category, category=category,
        severity="medium", file=file, line=line, message="check this")
        for reviewer, category, line in (
            ("security", "code-injection", 3), ("security", "code-injection", 1),
            ("security", "money-logic", 3), ("testing", "missing-test", 2))]
    results = [ReviewResult(
        reviewer=name, tool="llm", status="completed", file=file,
        findings=[item for item in findings if item.reviewer == name])
        for name in ("security", "testing")]
    cases = evaluation.load_cases(corpus[0])

    scores = evaluation.score(corpus[0], cases, {"a.py": {"results": [evaluation.dump_result(x) for x in results]}})

    assert scores["true_positives"] == 1 and scores["false_negatives"] == 0
    assert scores["false_positive_candidates"] == 1 and scores["unscored_observations"] == 2
    assert len(scores["unmatched_for_human_review"]) == 1


def test_failed_static_scan_remains_visible_and_does_not_remove_the_case(corpus, monkeypatch):
    def failed(path):
        return [ReviewResult(reviewer="security", tool="bandit", status="failed",
                             file=str(path), error="scanner timed out")]
    monkeypatch.setattr(evaluation, "collect_tools", failed)
    ask, _ = provider()

    report = run(corpus, runs=1, ask=ask)

    assert report["status"] == "partial" and report["finished_trials"] == 4
    for mode in ("single", "four"):
        repeat = report["modes"][mode]["repeats"][0]
        assert repeat["files"] == 2
        assert repeat["tools_and_ai"]["failed_results"] == 2
        assert repeat["tools_and_ai"]["false_negatives"] == 1


def test_aggregation_failure_saves_reviews_and_is_not_called_a_complete_run(corpus, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("format problem")
    monkeypatch.setattr(evaluation, "aggregate_reviews", broken)
    ask, sent = provider()

    report = run(corpus, runs=1, ask=ask)

    assert report["status"] == "partial" and len(sent) == 10
    assert len(report["aggregation_failures"]) == report["finished_trials"] == 4
    first = evaluation.read_record(corpus[1] / "trials/r001-c0001-single.json")
    assert "format problem" in first["aggregation_error"]
    assert first["report"] is None
    assert all(item["status"] == "completed" for item in first["results"])


def test_existing_study_requires_explicit_resume(corpus):
    run(corpus, runs=1, max_new_requests=0)
    with pytest.raises(ValueError, match="exists"):
        run(corpus, runs=1)


def test_concurrent_resume_is_refused(corpus):
    run(corpus, runs=1, max_new_requests=0)
    with evaluation.study_lock(corpus[1]):
        with pytest.raises(ValueError, match="another process"):
            run(corpus, runs=1, resume=True)


@pytest.mark.parametrize("options", [
    {"runs": 0}, {"runs": True}, {"interval": -1}, {"interval": 61},
    {"interval": float("nan")}, {"output_token_limit": 5}, {"max_new_requests": -1}])
def test_bad_study_settings_are_refused_without_scanning(corpus, options):
    with pytest.raises(ValueError):
        run(corpus, **options)
    assert corpus[2] == [] and not corpus[1].exists()
