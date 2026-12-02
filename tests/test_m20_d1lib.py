"""M20-D1 library units: exit-aware classification and runner log stats."""

import os

from scopepilot.outputs import classify_failure, parse_output
from scopepilot.runners import _output_log_stats
from scopepilot import accounts, scheduler
from helpers import exact, make_account, make_task

import pytest

pytestmark = pytest.mark.unit


def _bad_worker_result():
    return parse_output("worker", "not json")


def test_ac_d1_zero_exit_quoted_quota_is_never_quota():
    failure = classify_failure(
        _bad_worker_result(), "the worker wrote '429 rate limit' in prose",
        exit_code=0)
    assert failure.error_class == "incorrect_result"
    assert failure.counts_against_budget


def test_ac_d1_nonzero_exit_quota_text_remains_quota():
    failure = classify_failure(
        _bad_worker_result(), "HTTP 429 rate limit exceeded", exit_code=1)
    assert failure.error_class == "quota"
    assert not failure.counts_against_budget


def test_ac_d1_signal_empty_log_is_killed_not_quota_or_incorrect():
    failure = classify_failure(_bad_worker_result(), "", exit_code=-15)
    assert failure.error_class == "killed"
    assert not failure.counts_against_budget
    assert "SIGTERM" in failure.evidence


def test_ac_d1_signal_with_nonempty_log_uses_log_evidence():
    failure = classify_failure(
        _bad_worker_result(), "HTTP 429 rate limit exceeded", exit_code=-15)
    assert failure.error_class == "quota"


def test_ac_d1_binding_mismatch_still_has_precedence():
    doc = {
        "schema_version": 1, "project_id": "p1", "task_id": "t1",
        "task_revision": "t1-r1", "attempt_id": "a1",
        "candidate_sha": "c" * 40,
        "changed_files": [], "ac_map": [], "checks": [], "risks": [],
    }
    import json
    res = parse_output("worker", json.dumps(doc)).expect(project_id="other")
    assert res.error == "binding_mismatch"
    failure = classify_failure(res, "", exit_code=-15)
    assert failure.error_class == "incorrect_result"
    assert failure.counts_against_budget


def test_ac_d1_output_log_stats_totals_bytes_and_newest_mtime(tmp_path):
    a = tmp_path / "events.ndjson"
    b = tmp_path / "stderr.log"
    a.write_bytes(b"12345")
    b.write_bytes(b"1234567")
    os.utime(a, (100, 100))
    os.utime(b, (200, 200))
    stats = _output_log_stats(str(a), str(b))
    assert stats == {"log_bytes": 12, "last_output_at": 200}
    assert _output_log_stats(str(a), str(tmp_path / "missing")) == {
        "log_bytes": None, "last_output_at": 100}
    assert _output_log_stats(str(tmp_path / "missing"), str(tmp_path / "missing2")) == {
        "log_bytes": None, "last_output_at": None}


def test_ac_d1_revoke_terminal_attempt_records_end(env):
    make_account(env, "a1", grants=[("p1", "worker", "fake")])
    make_task(env, "t1", selector=exact("a1"))
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner}, now=env.clock.now())
    att = out["launched"][0]
    accounts.revoke(env.conn, "a1", now=env.clock.now() + 10)
    row = env.conn.execute(
        "SELECT state, ended_at, wall_seconds FROM attempts WHERE attempt_id=?",
        (att,)).fetchone()
    assert row["state"] == "stopped"
    assert row["ended_at"] is not None
    assert row["wall_seconds"] == pytest.approx(10)
