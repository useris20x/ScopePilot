"""M27D-CAP: AC-5 repair cap on CHANGES_REQUIRED re-queues in gates.py,
with the AC-6 unit coverage for the cap (FakeClock via the env fixture)."""

import json

import pytest

from scopepilot import gates, reports, scheduler
from helpers import (exact, make_account, make_repo, make_task,
                     push_candidate, task_row)
from test_m3_tick import evidence_for

pytestmark = pytest.mark.unit

GRANT = ("p1", "worker", "fake")
APP = {"notes.py": "x = 1\n"}


def _setup(env, *, max_attempts=None):
    canon, base, seed = make_repo(env.tmp_path / "repo")
    make_account(env, "acc-a", grants=[GRANT])
    make_task(env, "t1", selector=exact("acc-a"), base_sha=base,
              allowed_paths=["notes.py"], criteria=["AC-1"])
    if max_attempts is not None:
        env.conn.execute(
            "UPDATE projects SET policy=? WHERE project_id='p1'",
            (json.dumps({"max_attempts": max_attempts}),))
    return canon, base, seed


def _verified_submission(env, canon, seed, base):
    """Dispatch -> push candidate -> submit -> objective verify; the task
    is 'verified' and awaiting the task-gate verdict."""
    env.clock.advance(1)
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    att = out["launched"][0]
    sha = push_candidate(seed, att, APP, base=base)
    scheduler.submit_candidate(env.conn, attempt_id=att, candidate_sha=sha,
                               idempotency_key=f"s-{att}",
                               now=env.clock.now())
    gates.verify_submission(env.conn, canonical_repo=canon,
                            workdirs_dir=str(env.tmp_path / "wd"),
                            attempt_id=att, now=env.clock.now())
    return att, sha


def _changes_required(env, sha):
    return gates.record_verdict(
        env.conn, review_job_id=f"R-{sha[:12]}", gate="task",
        project_id="p1",
        subject_revision="t1-r1", criteria_revision="1",
        verdict="CHANGES_REQUIRED", candidate_sha=sha,
        findings=[{"criterion": "AC-1", "severity": "P1",
                   "status": "open"}],
        now=env.clock.now())


def _repair_cycle(env, canon, seed, base):
    """One full non-converging repair round ending in CHANGES_REQUIRED."""
    _, sha = _verified_submission(env, canon, seed, base)
    _changes_required(env, sha)


def _exhausted_events(env):
    return env.conn.execute(
        "SELECT payload FROM events WHERE kind='task.repair_exhausted'"
    ).fetchall()


def test_ac5_default_cap_parks_after_four_changes_required(env):
    """AC-5/AC-6: with no projects.policy max_attempts the default cap is
    4 — each CHANGES_REQUIRED re-queues while repair_count+1 < 4; the
    fourth parks the task as 'waiting' with task.repair_exhausted, the
    owner report lists it blocked, and it is never re-dispatched."""
    canon, base, seed = _setup(env)
    for i in range(3):
        _repair_cycle(env, canon, seed, base)
        task = task_row(env, "t1")
        assert task["status"] == "eligible"
        assert task["repair_count"] == i + 1
    _repair_cycle(env, canon, seed, base)

    task = task_row(env, "t1")
    assert task["status"] == "waiting"
    assert task["repair_count"] == 4
    events = _exhausted_events(env)
    assert len(events) == 1
    assert json.loads(events[0]["payload"]) == {"task_id": "t1",
                                                "repair_count": 4}
    # the verdict itself was still consumed normally
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events"
        " WHERE kind='verdict.changes_required'"
    ).fetchone()[0] == 4
    # a parked task is never re-dispatched
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    assert out["launched"] == []
    # the owner report lists the waiting task as blocked
    reports.transitions(env.conn, "p1", now=env.clock.now())
    row = env.conn.execute(
        "SELECT payload FROM events WHERE kind='owner.report_state'"
        " ORDER BY event_id DESC LIMIT 1").fetchone()
    assert "t1" in json.loads(row["payload"])["state"]["blocked"]


def test_ac5_project_policy_max_attempts_caps_earlier(env):
    """AC-5: projects.policy max_attempts=2 — the first
    CHANGES_REQUIRED re-queues, the second exhausts the budget."""
    canon, base, seed = _setup(env, max_attempts=2)
    _repair_cycle(env, canon, seed, base)
    task = task_row(env, "t1")
    assert task["status"] == "eligible"
    assert task["repair_count"] == 1
    assert _exhausted_events(env) == []

    _repair_cycle(env, canon, seed, base)
    task = task_row(env, "t1")
    assert task["status"] == "waiting"
    assert task["repair_count"] == 2
    events = _exhausted_events(env)
    assert len(events) == 1
    assert json.loads(events[0]["payload"]) == {"task_id": "t1",
                                                "repair_count": 2}


def test_ac5_cap_only_bounds_changes_required(env):
    """AC-5: INCONCLUSIVE and PASS verdicts are not repair re-queues —
    even at the cap boundary they leave the task verified/approved."""
    canon, base, seed = _setup(env)
    env.conn.execute(
        "UPDATE tasks SET repair_count=3 WHERE task_id='t1'")
    _, sha = _verified_submission(env, canon, seed, base)

    gates.record_verdict(
        env.conn, review_job_id="R-inc", gate="task", project_id="p1",
        subject_revision="t1-r1", criteria_revision="1",
        verdict="INCONCLUSIVE", candidate_sha=sha,
        now=env.clock.now())
    task = task_row(env, "t1")
    assert task["status"] == "verified"
    assert task["repair_count"] == 3
    assert _exhausted_events(env) == []

    gates.record_verdict(
        env.conn, review_job_id="R-pass", gate="task", project_id="p1",
        subject_revision="t1-r1", criteria_revision="1",
        verdict="PASS", candidate_sha=sha,
        criterion_evidence=evidence_for(env, canon, sha),
        now=env.clock.now())
    task = task_row(env, "t1")
    assert task["status"] == "approved"
    assert _exhausted_events(env) == []


def test_ac5_malformed_policy_falls_back_to_default(env):
    """AC-5: a non-integer projects.policy max_attempts is ignored — the
    default cap of 4 still applies."""
    canon, base, seed = _setup(env)
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id='p1'",
        (json.dumps({"max_attempts": "lots"}),))
    env.conn.execute(
        "UPDATE tasks SET repair_count=3 WHERE task_id='t1'")
    _repair_cycle(env, canon, seed, base)
    task = task_row(env, "t1")
    assert task["status"] == "waiting"
    assert task["repair_count"] == 4
    assert len(_exhausted_events(env)) == 1
