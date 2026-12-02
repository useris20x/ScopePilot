import json

import pytest

from scopepilot import outputs, schemas

pytestmark = pytest.mark.unit

REPORT = {
    "schema_version": 1,
    "project_id": "notes-b",
    "task_id": "T-save",
    "task_revision": "T-save-r2",
    "attempt_id": "a-1",
    "candidate_sha": "c" * 40,
    "changed_files": [{"path": "src/notes/storage.py", "change": "modified"}],
    "ac_map": [{"criterion_id": "AC-distinct-ids",
                "code": ["src/notes/storage.py"],
                "tests": ["tests/test_storage.py"]}],
    "checks": [{"spec": "notes.distinct-ids@1", "exit_status": 0,
                "status": "pass"}],
    "risks": [],
}

VERDICT = {
    "schema_version": 1,
    "review_job_id": "R42",
    "gate": "task",
    "project_id": "notes-b",
    "subject_revision": "T-save-r2",
    "criteria_revision": "2",
    "candidate_sha": "c" * 40,
    "verdict": "PASS",
    "findings": [],
    "assumptions": [],
}

PLAN = {
    "schema_version": 1,
    "project_id": "notes-b",
    "goal_revision": "G1-r1",
    "milestones": [{
        "milestone_id": "M1", "revision": "M1-r1", "outcome_id": "O1",
        "deadline": "2026-12-31T23:59:00Z",
        "tasks": [{
            "task_id": "T-save", "role": "worker", "backend": "fake",
            "outcome_id": "O1", "allowed_paths": ["src/notes/storage.py"],
            "acceptance_criteria": [{"id": "AC1", "text": "notes persist"}],
            "deadline": "2026-12-30T23:59:00Z",
        }],
    }],
}

FINDING = {"id": "F1", "rule": "AC-distinct-ids", "evidence": "r-347",
           "consequence": "dup ids", "clearance": "fix dedupe",
           "owner": "worker"}


def emit(doc, prefix="", suffix=""):
    return prefix + json.dumps(doc) + suffix


# -- extraction -----------------------------------------------------------

def test_clean_report_parses():
    r = outputs.parse_output("worker", emit(REPORT))
    assert r.ok and r.doc["task_id"] == "T-save"
    assert r.schema == "worker_report"


def test_prose_around_object_is_ignored():
    text = ("Working on it...\n" + emit(REPORT) +
            "\nDone — report above, no further notes.")
    assert outputs.parse_output("worker", text).ok


def test_fenced_json_block_parses():
    text = "Here is the report:\n```json\n" + json.dumps(REPORT) + "\n```\n"
    assert outputs.parse_output("worker", text).ok


def test_final_object_wins_over_earlier_ones():
    progress = {"note": "still working", "step": 1}
    text = emit(progress) + "\nfinal:\n" + emit(REPORT)
    r = outputs.parse_output("worker", text)
    assert r.ok and r.doc["task_id"] == "T-save"


def test_nested_braces_do_not_split_the_object():
    doc = dict(REPORT, summary='literal { braces } ok')
    r = outputs.parse_output("worker", emit(doc))
    assert r.ok and r.doc["summary"] == 'literal { braces } ok'


def test_role_mapping_covers_plan_and_verdict():
    for role in ("pm", "architect"):
        r = outputs.parse_output(role, emit(PLAN))
        assert r.ok and r.schema == "plan"
    r = outputs.parse_output("critic", emit(VERDICT))
    assert r.ok and r.schema == "critic_verdict"


def test_unknown_role_rejected():
    with pytest.raises(schemas.ValidationError):
        outputs.parse_output("superuser", "{}")


# -- malformed / ambiguous output -----------------------------------------

@pytest.mark.parametrize("text", ["", "   \n\t  ", None])
def test_empty(text):
    r = outputs.parse_output("worker", text)
    assert r.error == outputs.EMPTY and not r.ok


@pytest.mark.parametrize("text", [
    "all done, no structured output",
    "[1, 2, 3]",                     # JSON but not an object
    "'single quoted'",
    "{'a': 1}",                      # non-strict JSON
    '{"a": 1,}',                     # trailing comma is not strict
    '{"a": 1',                       # never closed
])
def test_not_json(text):
    assert outputs.parse_output("worker", text).error == outputs.NOT_JSON


def test_truncated_tail_rejects_instead_of_accepting_earlier_object():
    # the real report was cut off mid-stream; the earlier valid object
    # must not be silently accepted as the final result
    text = emit(REPORT) + "\nupdated report: " + '{"task_id": "T-save",'
    assert outputs.parse_output("worker", text).error == outputs.NOT_JSON


def test_prose_brace_before_final_object_is_superseded():
    # a stray brace group earlier in the stream is a failed candidate;
    # the final valid object still decides
    text = "note: pass --flag {x} to enable it\n" + emit(REPORT)
    assert outputs.parse_output("worker", text).ok


def test_prose_brace_after_final_object_fails():
    # the same brace group AFTER the report is the last candidate —
    # malformed, and the good report never substitutes for it
    text = emit(REPORT) + "\nnote: pass --flag {x} to enable it"
    r = outputs.parse_output("worker", text)
    assert r.error == outputs.NOT_JSON and r.doc is None


def test_schema_invalid_missing_required():
    bad = {k: v for k, v in REPORT.items() if k != "candidate_sha"}
    r = outputs.parse_output("worker", emit(bad))
    assert r.error == outputs.SCHEMA_INVALID
    assert "candidate_sha" in r.detail
    assert r.doc == bad  # rejected doc kept for diagnostics


def test_schema_invalid_extra_property_and_bad_enum():
    assert outputs.parse_output(
        "worker", emit({**REPORT, "extra": 1})
    ).error == outputs.SCHEMA_INVALID
    assert outputs.parse_output(
        "critic", emit({**VERDICT, "verdict": "LGTM"})
    ).error == outputs.SCHEMA_INVALID


def test_invalid_final_object_is_not_replaced_by_earlier_valid_one():
    # ambiguity resolves to the FINAL object; no fallback to a stale one
    text = emit(REPORT) + "\nsummary: " + json.dumps({"partial": True})
    r = outputs.parse_output("worker", text)
    assert r.error == outputs.SCHEMA_INVALID and not r.ok


def test_malformed_final_object_cannot_fall_back_to_earlier_valid():
    # the tail looks like a JSON object but is not strict JSON; the
    # earlier complete report must not be silently accepted instead
    for tail in ('{"task_id": "T-save",}',   # trailing comma
                 '{"task_id" "T-save"}',     # missing colon
                 '{"a": 1,,}',               # stray comma
                 '{"a": }',                  # missing value
                 '{"a": 1}x{"b": 2',         # garbage then re-open
                 "{'task_id': 'wrong'}",     # python dict, not JSON
                 "{not_json}",               # bare word
                 "{unquoted: 1}",            # unquoted key
                 "{123: 456}",               # numeric key
                 "{,}"):                     # pure punctuation
        text = emit(REPORT) + "\nfixed report: " + tail
        r = outputs.parse_output("worker", text)
        assert r.error == outputs.NOT_JSON and r.doc is None, tail
    # a trailing object that IS strict JSON but fails the schema is a
    # different error class — still never the earlier valid report
    r = outputs.parse_output(
        "worker", emit(REPORT) + "\n" + json.dumps({"partial": True}))
    assert r.error == outputs.SCHEMA_INVALID and r.doc == {"partial": True}


def test_nested_fragment_of_invalid_object_is_not_accepted():
    # the inner object is a fully valid report, but it lives inside a
    # malformed enclosing object — accepting it would bind stale work
    text = '{"envelope": ' + json.dumps(REPORT) + ', "oops": }'
    r = outputs.parse_output("worker", text)
    assert r.error == outputs.NOT_JSON and r.doc is None


def test_nested_fragment_of_truncated_object_is_not_accepted():
    text = '{"envelope": ' + json.dumps(REPORT) + ', "oops"'
    r = outputs.parse_output("worker", text)
    assert r.error == outputs.NOT_JSON and r.doc is None


def test_unterminated_string_in_tail_is_truncated():
    text = emit(REPORT) + '\n{"a": "x}'
    assert outputs.parse_output("worker", text).error == outputs.NOT_JSON


def test_malformed_earlier_candidate_superseded_by_valid_final():
    # only the FINAL candidate decides; noise earlier in the stream
    # (even object-shaped noise) does not poison a clean final object
    text = '{"oops": ,} progress\n' + emit(REPORT)
    r = outputs.parse_output("worker", text)
    assert r.ok and r.doc["task_id"] == "T-save"


@pytest.mark.parametrize("tail", [
    '{"a": NaN}', '{"a": Infinity}', '{"a": -Infinity}',
    '{"a": 1, "b": NaN}',
])
def test_non_json_constants_are_rejected(tail):
    # Python's json accepts NaN/Infinity by default; strict JSON does not
    assert outputs.parse_output("worker", tail).error == outputs.NOT_JSON
    text = emit(REPORT) + "\n" + tail
    assert outputs.parse_output("worker", text).error == outputs.NOT_JSON


def test_non_json_constant_inside_report_is_rejected():
    # json.dumps emits bare NaN for float("nan") — still not strict JSON
    bad = json.dumps({**REPORT, "summary": float("nan")})
    assert "NaN" in bad
    assert outputs.parse_output("worker", bad).error == outputs.NOT_JSON


def test_object_shaped_text_inside_string_stays_inside():
    doc = dict(REPORT, summary='a fake {"task_id": "T-x"} mention')
    r = outputs.parse_output("worker", emit(doc))
    assert r.ok and r.doc["task_id"] == "T-save"


def test_trailing_python_dict_after_fence_is_not_json():
    # a non-strict object AFTER the fenced report is the final
    # candidate — the good fenced block must not silently substitute
    text = ("notes: [see below]\n```\n" + json.dumps(REPORT) +
            "\n```\n{'python': 'dict, not json'}")
    r = outputs.parse_output("worker", text)
    assert r.error == outputs.NOT_JSON and r.doc is None


def test_three_objects_last_one_wins():
    stale = dict(REPORT, task_id="T-old")
    text = emit({"step": 1}) + emit(stale) + emit(REPORT)
    r = outputs.parse_output("worker", text)
    assert r.ok and r.doc["task_id"] == "T-save"


# -- schema-required sections ------------------------------------------------

def test_verdict_requires_findings_and_assumptions():
    for key in ("findings", "assumptions"):
        bad = {k: v for k, v in VERDICT.items() if k != key}
        r = outputs.parse_output("critic", emit(bad))
        assert r.error == outputs.SCHEMA_INVALID and key in r.detail


def test_plan_task_requires_deadline():
    bad = json.loads(json.dumps(PLAN))
    del bad["milestones"][0]["tasks"][0]["deadline"]
    r = outputs.parse_output("architect", emit(bad))
    assert r.error == outputs.SCHEMA_INVALID and "deadline" in r.detail


# -- binding ---------------------------------------------------------------

def test_binding_match_returns_same_result():
    r = outputs.parse_output("worker", emit(REPORT))
    bound = r.expect(task_id="T-save", task_revision="T-save-r2",
                     candidate_sha="c" * 40, project_id="notes-b")
    assert bound is r


def test_binding_mismatch_names_the_field():
    r = outputs.parse_output("worker", emit(REPORT))
    bad = r.expect(task_id="T-other")
    assert bad.error == outputs.BINDING_MISMATCH and not bad.ok
    assert "task_id" in bad.detail and "T-other" in bad.detail
    # a stale revision is a different subject too
    stale = r.expect(task_revision="T-save-r1")
    assert stale.error == outputs.BINDING_MISMATCH


def test_binding_unknown_key_is_a_mismatch_not_a_pass():
    r = outputs.parse_output("worker", emit(REPORT))
    bad = r.expect(outcome_id="O1")  # not a report binding field
    assert bad.error == outputs.BINDING_MISMATCH
    assert "not a binding field" in bad.detail


def test_binding_not_checked_on_failed_result():
    r = outputs.parse_output("worker", "no json here")
    assert r.expect(task_id="T-save") is r
    assert r.error == outputs.NOT_JSON


def test_critic_binding_uses_subject_and_review_job():
    r = outputs.parse_output("critic", emit(VERDICT))
    assert r.expect(subject_revision="T-save-r2", review_job_id="R42",
                    gate="task").ok
    assert r.expect(subject_revision="M1-r1").error == \
        outputs.BINDING_MISMATCH


def test_plan_binding_uses_goal_revision():
    r = outputs.parse_output("architect", emit(PLAN))
    assert r.expect(goal_revision="G1-r1", project_id="notes-b").ok
    assert r.expect(goal_revision="G2-r1").error == \
        outputs.BINDING_MISMATCH


# -- findings ---------------------------------------------------------------

def _finding(**kw):
    return {**FINDING, **kw}


def test_missing_finding_severity_defaults_to_p2_and_blocks():
    doc = {**VERDICT, "verdict": "CHANGES_REQUIRED",
           "findings": [_finding()]}
    r = outputs.parse_output("critic", emit(doc))
    assert r.ok and r.doc["findings"][0]["severity"] == "P2"
    assert r.blocking_findings() == r.doc["findings"]


def test_only_p1_p2_findings_block():
    doc = {**VERDICT, "findings": [
        _finding(id="F1", severity="P1"),
        _finding(id="F2"),                 # missing -> P2
        _finding(id="F3", severity="P3"),  # advisory, never blocks
    ]}
    r = outputs.parse_output("critic", emit(doc))
    assert [f["id"] for f in r.blocking_findings()] == ["F1", "F2"]
    clean = outputs.parse_output("critic", emit(VERDICT))
    assert clean.blocking_findings() == []
    worker = outputs.parse_output("worker", emit(REPORT))
    assert worker.blocking_findings() == []


def test_only_open_findings_block():
    doc = {**VERDICT, "findings": [
        _finding(id="F1", severity="P1", status="resolved"),
        _finding(id="F2", severity="P2", status="open"),
        _finding(id="F3"),                 # missing status -> open
        _finding(id="F4", status="resolved"),  # resolved P2 -> cleared
        _finding(id="F5", severity="P3", status="open"),
    ]}
    r = outputs.parse_output("critic", emit(doc))
    assert r.ok
    assert r.doc["findings"][2]["status"] == "open"
    assert [f["id"] for f in r.blocking_findings()] == ["F2", "F3"]


def test_finding_status_defaults_to_open():
    r = outputs.parse_output(
        "critic", emit({**VERDICT, "findings": [_finding(severity="P3")]}))
    assert r.doc["findings"][0]["status"] == "open"
    # P3 is advisory even while open
    assert r.blocking_findings() == []


# -- failure classification ---------------------------------------------------

def result(**kw):
    return outputs.Result("worker", "worker_report", **kw)


@pytest.mark.parametrize("log,cls", [
    ("Error: HTTP 429 rate limit exceeded", "quota"),
    ("insufficient_quota: out of tokens", "quota"),
    ("401 Unauthorized: invalid api key", "auth"),
    ("permission denied for account profile", "auth"),
    ("provider error: unknown model 'x-9'", "model"),
    ("model does not exist on this account", "model"),
    ("attempt timed out after 900s", "timeout"),
    ("context deadline exceeded", "timeout"),
    ("curl: (7) connection refused", "infra"),
    ("upstream returned 503 service unavailable", "infra"),
    ("ECONNRESET while reading session", "infra"),
])
def test_provider_failures_do_not_count(log, cls):
    f = outputs.classify_failure(result(error="not_json"), log, exit_code=1)
    assert f.error_class == cls
    assert f.counts_against_budget is False
    assert f.evidence


def test_class_order_decides_when_several_signatures_match():
    # timeout precedes infra in the signature table
    f = outputs.classify_failure(result(error="empty"),
                                 "timed out; upstream 503", exit_code=1)
    assert f.error_class == "timeout"


def test_unusable_output_is_incorrect_result():
    for err in (outputs.EMPTY, outputs.NOT_JSON, outputs.SCHEMA_INVALID):
        f = outputs.classify_failure(result(error=err), "attempt ended",
                                     exit_code=1)
        assert f.error_class == "incorrect_result"
        assert f.counts_against_budget is True


def test_binding_mismatch_is_never_excused_by_log_noise():
    # a well-formed artifact for a different subject is bad work, not a
    # provider failure — even if the log happens to mention quota
    bad = outputs.parse_output("worker", emit(REPORT)).expect(
        task_id="T-other")
    f = outputs.classify_failure(bad, "429 rate limit exceeded")
    assert f.error_class == "incorrect_result"
    assert f.counts_against_budget is True


def test_unexplained_failure_is_incorrect_result_and_counts():
    # "other" is not a class: a failure with no provider signature and
    # no usable artifact is charged as bad work so it cannot retry free
    ok = outputs.parse_output("worker", emit(REPORT))
    for res in (ok, None):
        f = outputs.classify_failure(res, "process exited", exit_code=1)
        assert f.error_class == "incorrect_result"
        assert f.counts_against_budget is True


def test_empty_log_without_signal_is_unknown():
    f = outputs.classify_failure(None, "")
    assert f.error_class == "unknown" and f.counts_against_budget


def test_error_class_is_always_a_known_class():
    classes = {"quota", "auth", "model", "timeout", "infra",
               "incorrect_result", "killed", "unknown"}
    cases = [
        (None, "", None),
        (None, "mystery", 1),
        (result(error="empty"), "429", 1),
        (result(error="not_json"), "401 auth", 1),
        (result(error="not_json"), "timed out", 1),
        (result(error="not_json"), "no such model", 1),
        (result(error="not_json"), "econnreset", 1),
        (result(error="not_json"), "bye", 1),
    ]
    seen = {outputs.classify_failure(res, log, exit_code=exit_code).error_class
            for res, log, exit_code in cases}
    assert seen <= classes and "incorrect_result" in seen
