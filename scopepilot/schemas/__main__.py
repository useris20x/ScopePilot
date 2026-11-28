"""Self-check: validate one good and one bad document per bundled schema.

Run: python -m scopepilot.schemas
"""

import json

from . import available, load_schema, validate, ValidationError

_PLAN = {
    "schema_version": 1,
    "project_id": "notes-b",
    "goal_revision": "G1-r1",
    "milestones": [{
        "milestone_id": "M1",
        "revision": "M1-r1",
        "outcome_id": "O-notes-persist",
        "journey": "operator saves a note, reopens, sees it",
        "deadline": "2026-12-31T23:59:00Z",
        "tasks": [{
            "task_id": "T-save",
            "role": "worker",
            "backend": "fake",
            "outcome_id": "O-notes-persist",
            "allowed_paths": ["src/notes/storage.py", "tests/test_storage.py"],
            "mandatory_checks": ["notes.distinct-ids@1"],
            "acceptance_criteria": [
                {"id": "AC-distinct-ids",
                 "text": "saved notes get distinct ids"}],
            "deadline": "2026-12-30T23:59:00Z",
            "account_selector": {"mode": "exact", "id": "worker-team-b"},
        }],
    }],
}

_REPORT = {
    "schema_version": 1,
    "project_id": "notes-b",
    "task_id": "T-save",
    "task_revision": "T-save-r2",
    "attempt_id": "a-1",
    "candidate_sha": "c" * 40,
    "changed_files": [{"path": "src/notes/storage.py", "change": "modified"}],
    "ac_map": [{"criterion_id": "AC-distinct-ids",
                "code": ["src/notes/storage.py"],
                "tests": ["tests/test_storage.py"],
                "evidence": ["check-result-347"]}],
    "checks": [{"spec": "notes.distinct-ids@1", "exit_status": 0,
                "status": "pass"}],
    "risks": [],
}

_VERDICT = {
    "schema_version": 1,
    "review_job_id": "R42",
    "gate": "task",
    "project_id": "notes-b",
    "subject_revision": "T-save-r2",
    "criteria_revision": "2",
    "candidate_sha": "c" * 40,
    "verdict": "PASS",
    "criterion_evidence": {"AC-distinct-ids": ["check-result-347"]},
    "findings": [{"id": "F1", "rule": "AC-distinct-ids",
                  "evidence": "check-result-347",
                  "consequence": "none", "clearance": "n/a",
                  "owner": "worker"}],
    "assumptions": [{"id": "A1", "claim": "worker report names real files",
                     "status": "open"}],
}


def _expect_ok(name, doc):
    out = validate(name, json.loads(json.dumps(doc)))
    return out


def _expect_bad(name, doc):
    try:
        validate(name, doc)
    except ValidationError:
        return
    raise AssertionError(f"{name}: invalid document was accepted")


def _without(doc, *keys):
    return {k: v for k, v in doc.items() if k not in keys}


def selfcheck():
    plan = _expect_ok("plan", _PLAN)
    assert plan["milestones"][0]["tasks"][0]["revision"] == 1
    assert plan["milestones"][0]["tasks"][0]["dependencies"] == []
    _expect_bad("plan", {**_PLAN, "milestones": []})
    _expect_bad("plan", {**_PLAN, "project_id": 7})
    no_dl = json.loads(json.dumps(_PLAN))
    del no_dl["milestones"][0]["tasks"][0]["deadline"]
    _expect_bad("plan", no_dl)

    _expect_ok("worker_report", _REPORT)
    bad = dict(_REPORT, changed_files=[{"path": "x", "change": "moved"}])
    _expect_bad("worker_report", bad)
    _expect_bad("worker_report", {**_REPORT, "extra": 1})

    verdict = _expect_ok("critic_verdict", _VERDICT)
    # missing severity defaults to P2, missing status defaults to open
    assert verdict["findings"][0]["severity"] == "P2"
    assert verdict["findings"][0]["status"] == "open"
    # findings and assumptions are required, empty lists are explicit
    _expect_bad("critic_verdict", _without(_VERDICT, "findings"))
    _expect_bad("critic_verdict", _without(_VERDICT, "assumptions"))
    resolved = _expect_ok("critic_verdict", {**_VERDICT, "findings": [
        {**_VERDICT["findings"][0], "status": "resolved"}]})
    assert resolved["findings"][0]["status"] == "resolved"
    _expect_bad("critic_verdict", {**_VERDICT, "verdict": "LGTM"})
    bad_f = dict(_VERDICT, findings=[{"id": "F1", "severity": "P9"}])
    _expect_bad("critic_verdict", bad_f)
    bad_s = dict(_VERDICT, findings=[
        {**_VERDICT["findings"][0], "status": "closed"}])
    _expect_bad("critic_verdict", bad_s)

    # JSON equality: a boolean is not a number (true is not 1)
    _expect_bad("plan", {**_PLAN, "schema_version": True})
    _expect_bad("critic_verdict", {**_VERDICT, "schema_version": True})
    _expect_bad({"const": 1}, True)
    _expect_bad({"const": 1}, False)
    _expect_bad({"enum": [1, 2]}, True)
    assert _expect_ok({"enum": [1, 2]}, 1.0) == 1.0
    _expect_bad({"const": {"v": 1}}, {"v": True})   # nested
    _expect_bad({"const": [1, 2]}, [True, 2])       # nested
    _expect_bad({"properties": {"v": {"const": 1}}}, {"v": True})
    _expect_bad({"items": {"enum": [1, 2]}}, [1, True])

    # every bundled schema parses and has a matching self-check above
    for name in available():
        load_schema(name)
    assert set(available()) == {"plan", "worker_report", "critic_verdict"}
    print("schemas selfcheck: ok")


if __name__ == "__main__":
    selfcheck()
