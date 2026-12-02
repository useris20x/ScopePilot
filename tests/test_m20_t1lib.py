import json

import pytest

from helpers import exact, make_project
from scopepilot import contracts, schemas
from scopepilot.errors import Conflict
from scopepilot.schemas import ValidationError
from scopepilot.threats import (checklist_ids, checklist_text,
                                parse_threat_ids, required_threat_ids,
                                task_tier, validate_threat_map)

IDS = [f"T{i}" for i in range(1, 9)]


@pytest.mark.unit
def test_ac_t1_resource_loading_and_checklist_order():
    text = checklist_text()
    assert text.startswith("# Threat checklist for tier A work")
    assert [line[:2] for line in text.splitlines()[1:]] == IDS
    assert checklist_ids() == IDS
    assert "T8 Secrets:" in text


@pytest.mark.unit
def test_ac_t1_parse_threat_ids_narrows_to_canonical_order():
    for value in ("T3,T1", ["T3", "T1"], ("T3", "T1")):
        assert parse_threat_ids(value) == ["T1", "T3"]
    assert parse_threat_ids(" T8 , T2 ") == ["T2", "T8"]


@pytest.mark.unit
def test_ac_t1_parse_threat_ids_rejects_empty_unknown_and_nonstring():
    for bad in (None, "", " ", [], (), "T9", "t1", "T1,,T2",
                ["T1", ""], ["T1", 3]):
        with pytest.raises(Conflict):
            parse_threat_ids(bad)


@pytest.mark.unit
def test_ac_t1_task_tier_mapping_and_required_narrowing():
    assert task_tier("A") == "A"
    assert task_tier("B") == "B"
    assert task_tier("C") == "C"
    assert task_tier("high") == "A"
    assert task_tier("critical") == "A"
    assert task_tier("low") == "C"
    assert task_tier("cosmetic") == "C"
    for risk in ("normal", "medium", "", None, "a"):
        assert task_tier(risk) == "B"

    task = {"risk": "high", "threats": json.dumps(["T4", "T2"])}
    assert required_threat_ids(task) == ["T2", "T4"]
    assert required_threat_ids({"risk": "normal", "threats": "[]"}) == []


@pytest.mark.unit
def test_ac_t1_validate_threat_map_accepts_both_valid_shapes():
    validate_threat_map({
        "T1": "n/a: worker has no direct canonical access",
        "T2": "mitigated: scopepilot/sandbox.py:42; test: test_isolated_path",
    }, ["T2", "T1"])


@pytest.mark.unit
def test_ac_t1_validate_threat_map_rejects_absent_and_nonobject():
    for bad in (None, [], "x"):
        with pytest.raises(Conflict):
            validate_threat_map(bad, ["T1"])


@pytest.mark.unit
@pytest.mark.parametrize("mapping,missing", [
    ({}, ["T1", "T2"]),
    ({"T1": "n/a: reason"}, ["T2"]),
    ({"T1": " ", "T2": "n/a: reason"}, ["T1"]),
    ({"T1": None, "T2": "n/a: reason"}, ["T1"]),
])
def test_ac_t1_validate_threat_map_missing_or_empty_entries(mapping, missing):
    with pytest.raises(Conflict) as excinfo:
        validate_threat_map(mapping, ["T1", "T2"])
    message = str(excinfo.value)
    assert "missing" in message
    for tid in missing:
        assert tid in message


@pytest.mark.unit
def test_ac_t1_validate_threat_map_rejects_unknown_ids():
    mapping = {"T1": "n/a: reason", "T9": "n/a: not a checklist item"}
    with pytest.raises(Conflict, match="unknown threat id"):
        validate_threat_map(mapping, ["T1"])


@pytest.mark.unit
@pytest.mark.parametrize("value", [
    "n/a:",
    "n/a:   ",
    "N/A: reason",
    "mitigated: scopepilot/x.py; test: test_x",
    "mitigated: scopepilot/x.py:abc; test: test_x",
    "mitigated: scopepilot/x.py:0; test: test_x",
    "mitigated: scopepilot/x.py:2; test:",
    "mitigated: scopepilot/x.py:2; test:   ",
    "mitigated: scopepilot/x.py:2;test: test_x",
    "plain text",
    3,
])
def test_ac_t1_validate_threat_map_rejects_bad_formats(value):
    with pytest.raises(Conflict, match="bad threat_map format"):
        validate_threat_map({"T1": value}, ["T1"])


def _add_task(env, task_id, **kwargs):
    make_project(env)
    contracts.add_task(
        env.conn, task_id=task_id, task_revision=1, project_id="p1",
        goal_revision="G1", milestone_revision="M1", outcome_id="O1",
        role="worker", backend="fake", account_selector=exact("a"),
        now=env.clock.now(), **kwargs)


def _latest_task(env, task_id):
    return env.conn.execute(
        "SELECT * FROM tasks WHERE task_id=?"
        " ORDER BY task_revision DESC LIMIT 1", (task_id,)).fetchone()


@pytest.mark.unit
def test_ac_t1_add_task_stores_risk_and_narrowed_threats_real_sqlite(env):
    with pytest.raises(Conflict, match="unknown threat id"):
        _add_task(env, "t-bad", risk="high", threats=["T9"])
    assert _latest_task(env, "t-bad") is None

    _add_task(env, "t-narrow", risk="high", threats="T3,T1")
    row = _latest_task(env, "t-narrow")
    assert row["risk"] == "high"
    assert json.loads(row["threats"]) == ["T1", "T3"]
    assert required_threat_ids(row) == ["T1", "T3"]


@pytest.mark.unit
def test_ac_t1_tier_a_empty_threats_defaults_to_full_checklist_real_sqlite(
        env):
    _add_task(env, "t-full", risk="A")
    row = _latest_task(env, "t-full")
    assert json.loads(row["threats"]) == []
    assert required_threat_ids(row) == IDS


@pytest.mark.unit
def test_ac_t1_revise_task_preserves_narrowed_threats_real_sqlite(env):
    _add_task(env, "t-revise", risk="critical", threats=["T4", "T2"])
    assert contracts.revise_task(env.conn, "t-revise", project_id="p1",
                                 now=env.clock.now()) == 2
    row = _latest_task(env, "t-revise")
    assert row["task_revision"] == 2
    assert json.loads(row["threats"]) == ["T2", "T4"]
    assert required_threat_ids(row) == ["T2", "T4"]


@pytest.mark.unit
def test_ac_t1_non_a_tasks_require_no_map_and_default_risk_real_sqlite(env):
    _add_task(env, "t-normal")
    row = _latest_task(env, "t-normal")
    assert row["risk"] == "normal"
    assert required_threat_ids(row) == []

    _add_task(env, "t-low", risk="low", threats=["T1"])
    row = _latest_task(env, "t-low")
    assert required_threat_ids(row) == []


def _report(**extra):
    report = {
        "schema_version": 1,
        "project_id": "p1",
        "task_id": "T-save",
        "task_revision": "T-save-r1",
        "attempt_id": "a-1",
        "candidate_sha": "c" * 40,
        "changed_files": [{"path": "x.py", "change": "modified"}],
        "ac_map": [{"criterion_id": "AC-x", "code": ["x.py"],
                    "tests": ["tests/test_x.py"]}],
        "checks": [{"spec": "x@1", "exit_status": 0, "status": "pass"}],
        "risks": [],
    }
    report.update(extra)
    return report


@pytest.mark.unit
def test_ac_t1_worker_report_schema_accepts_optional_threat_map():
    schemas.validate("worker_report", _report())
    out = schemas.validate("worker_report", _report(threat_map={
        "T1": "n/a: no worker-writable executable path",
        "T2": "mitigated: scopepilot/sandbox.py:42; test: test_isolated_path",
    }))
    assert out["threat_map"]["T1"].startswith("n/a: ")


@pytest.mark.unit
def test_ac_t1_worker_report_schema_rejects_unknown_top_level_fields():
    with pytest.raises(ValidationError, match="unexpected property"):
        schemas.validate("worker_report", _report(unknown_field="x"))


@pytest.mark.unit
def test_ac_t1_worker_report_schema_threat_map_values_are_strings():
    with pytest.raises(ValidationError):
        schemas.validate("worker_report", _report(threat_map={"T1": 3}))
