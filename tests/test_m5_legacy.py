"""M5 legacy canonical fallback and reconcile-default report coverage."""

import pytest

from scopepilot import autopilot, decisions, scheduler
from scopepilot.autopilot import run_forever, tick, tick_all
from scopepilot.db import tx
from scopepilot.policy import load_policy

from helpers import make_project, make_repo


pytestmark = pytest.mark.integration


def _make_legacy_repo(tmp_path, monkeypatch):
    # Git may default safe.bareRepository to "explicit" on this host.
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "safe.bareRepository")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "all")
    return make_repo(tmp_path)


def _insert_pending_promotion(env, intent_id, project_id, expected_old):
    with tx(env.conn):
        env.conn.execute(
            "INSERT INTO promotions (intent_id, project_id,"
            " milestone_revision, target_ref, expected_old, new_sha,"
            " marker_ref, status, created_at) VALUES"
            " (?, ?, 'M1', 'refs/heads/staging', ?, ?, ?,"
            " 'pending', '0')",
            (intent_id, project_id, expected_old, "d" * 40,
             f"refs/scopepilot/promotions/{intent_id}"))


def test_single_project_tick_all_uses_legacy_canonical(env, monkeypatch):
    canon, head, _ = _make_legacy_repo(env.tmp_path, monkeypatch)
    assert canon == str(env.tmp_path / "canon.git")
    make_project(env, "p1")
    _insert_pending_promotion(env, "legacy-p1", "p1", head)

    reports = tick_all(env.conn, {"fake": env.runner},
                       now=env.clock.now(), policy=load_policy())

    assert reports["p1"].promotions_reconciled["unapplied"] == ["legacy-p1"]
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='canonical.missing'"
        " AND project_id='p1'").fetchone()[0] == 0


def test_run_forever_once_preserves_legacy_canonical(env, monkeypatch):
    canon, head, _ = _make_legacy_repo(env.tmp_path, monkeypatch)
    assert canon == str(env.tmp_path / "canon.git")
    make_project(env, "p1")
    _insert_pending_promotion(env, "daemon-p1", "p1", head)

    reports = run_forever(
        env.conn, project_id=None, once=True,
        policy=load_policy(), runners={"fake": env.runner},
        clock=env.clock)

    assert reports[0]["p1"].promotions_reconciled["unapplied"] == ["daemon-p1"]
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='canonical.missing'"
        " AND project_id='p1'").fetchone()[0] == 0


def test_two_projects_do_not_share_legacy_canonical(env, monkeypatch):
    _make_legacy_repo(env.tmp_path, monkeypatch)
    make_project(env, "p1")
    make_project(env, "p2")

    reports = tick_all(env.conn, {"fake": env.runner},
                       now=env.clock.now(), policy=load_policy())

    assert reports["p1"].promotions_reconciled == {
        "applied": [], "unapplied": [], "held": []}
    assert env.conn.execute(
        "SELECT payload FROM events WHERE kind='canonical.missing'"
        " AND project_id='p1'").fetchone() is not None


def test_multi_project_tick_ignores_legacy_canonical(env, monkeypatch):
    """Milestone-critic F1: a project-scoped tick in a multi-project
    deployment must not resolve the shared legacy canon.git either —
    the sole-project restriction applies to every entry point."""
    canon, head, _ = _make_legacy_repo(env.tmp_path, monkeypatch)
    make_project(env, "p1")
    make_project(env, "p2")
    _insert_pending_promotion(env, "legacy-x", "p1", head)

    rep = tick(env.conn, "p1", {"fake": env.runner},
               now=env.clock.now(), policy=load_policy())

    assert rep.promotions_reconciled == {
        "applied": [], "unapplied": [], "held": []}

    reports = run_forever(
        env.conn, project_id="p1", once=True,
        policy=load_policy(), runners={"fake": env.runner},
        clock=env.clock)

    assert reports[0].promotions_reconciled == {
        "applied": [], "unapplied": [], "held": []}


def test_single_project_tick_uses_legacy_canonical(env, monkeypatch):
    """The fallback is retained for a genuine sole-project deployment:
    a project-scoped tick still resolves data_dir/../canon.git."""
    canon, head, _ = _make_legacy_repo(env.tmp_path, monkeypatch)
    make_project(env, "p1")
    _insert_pending_promotion(env, "legacy-y", "p1", head)

    rep = tick(env.conn, "p1", {"fake": env.runner},
               now=env.clock.now(), policy=load_policy())

    assert rep.promotions_reconciled["unapplied"] == ["legacy-y"]


def test_tick_keeps_reconcile_only_defaults(env, monkeypatch):
    make_project(env, "p1")
    monkeypatch.setattr(
        scheduler, "reconcile",
        lambda *args, **kwargs: {"defaults_applied": ["q-reconcile"]})
    monkeypatch.setattr(
        decisions, "apply_due_defaults",
        lambda conn, now=None, project_id=None: [])
    monkeypatch.setattr(autopilot, "_project_steps", lambda *args, **kwargs: None)

    report = tick(env.conn, "p1", {"fake": env.runner},
                  now=env.clock.now(), policy=load_policy())

    assert report.defaults_applied == ["q-reconcile"]


def test_tick_merges_and_deduplicates_both_default_sources(env, monkeypatch):
    make_project(env, "p1")
    monkeypatch.setattr(
        scheduler, "reconcile",
        lambda *args, **kwargs: {
            "defaults_applied": ["q-reconcile", "q-shared"]})
    monkeypatch.setattr(
        decisions, "apply_due_defaults",
        lambda conn, now=None, project_id=None: ["q-shared", "q-tick"])
    monkeypatch.setattr(autopilot, "_project_steps", lambda *args, **kwargs: None)

    report = tick(env.conn, "p1", {"fake": env.runner},
                  now=env.clock.now(), policy=load_policy())

    assert report.defaults_applied == ["q-reconcile", "q-shared", "q-tick"]


def _insert_decision(env, question_id, project_id):
    with tx(env.conn):
        env.conn.execute(
            "INSERT INTO decisions"
            " (question_id, project_id, decision_class, owner, created_at)"
            " VALUES (?, ?, 'technical', 'owner', ?)",
            (question_id, project_id, str(env.clock.now())))


def test_tick_all_preserves_reconcile_defaults_and_attributes_global_defaults(
        env, monkeypatch):
    make_project(env, "p1")
    make_project(env, "p2")
    for qid, pid in (
            ("q-shared", "p1"), ("q-global-p1", "p1"),
            ("q-global-p2", "p2")):
        _insert_decision(env, qid, pid)

    def reconcile_with_defaults(conn, runners, *, now, project_id):
        return {
            "defaults_applied": {
                "p1": ["q-reconcile-only", "q-shared"],
                "p2": ["q-reconcile-only-p2"],
            }[project_id]}

    monkeypatch.setattr(scheduler, "reconcile", reconcile_with_defaults)
    monkeypatch.setattr(
        decisions, "apply_due_defaults",
        lambda conn, now=None, project_id=None: (
            ["q-shared", "q-global-p1", "q-global-p2"]
            if project_id is None else []))
    monkeypatch.setattr(autopilot, "_project_steps", lambda *args, **kwargs: None)
    monkeypatch.setattr(scheduler, "dispatch_pass_all", lambda *args, **kwargs: {})

    reports = tick_all(env.conn, {"fake": env.runner},
                       now=env.clock.now(), policy=load_policy())

    assert reports["p1"].defaults_applied == [
        "q-reconcile-only", "q-shared", "q-global-p1"]
    assert reports["p2"].defaults_applied == [
        "q-reconcile-only-p2", "q-global-p2"]
