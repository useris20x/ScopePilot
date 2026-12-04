"""M27D-AUTO: safe auto-submit of still-running local workers (AC-1..AC-4, AC-6, T1..T4)."""

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from scopepilot import gitops, outputs, scheduler, verifier
from scopepilot.autopilot import CANDIDATE_GRACE_S, tick
from scopepilot.db import connect
from scopepilot.policy import load_policy
from scopepilot.runners import FakeRunner, LocalRunner
from helpers import (attempt_row, exact, free_account_slots, make_account,
                     make_project, make_task)
from test_m16_live_worker import _install_no_secret_read_guard

LOCAL_GRANT = ("p1", "worker", "local")
CRITIC_GRANT = ("p1", "critic", "local")
ACPX_GRANT = ("p1", "worker", "acpx")
FAKE_GRANT = ("p1", "worker", "fake")


@pytest.fixture(autouse=True)
def fake_scope_observation_for_unit_tests(request, monkeypatch):
    if request.node.get_closest_marker("integration") is not None:
        return

    def observe(rec):
        if rec.get("status") in ("cancelled", "finished", "exited"):
            return "gone", {}
        return "live", {}

    monkeypatch.setattr(scheduler, "_observe_scope_state", observe)


def do_tick(env, conn=None, runner=None, runners=None):
    runner = runner or env.runner
    runner_map = runners if runners is not None else {"local": runner}
    return tick(conn or env.conn, "p1", runner_map,
                now=env.clock.now(), policy=load_policy())


def make_canonical(env, extra_files=None):
    make_project(env, "p1")
    canon = gitops.init_canonical(os.path.join(env.data_dir, "repos"), "p1")
    seed = str(env.tmp_path / "seed")
    gitops.git("clone", canon, seed)
    Path(seed, "README.md").write_text("seed\n")
    for rel, text in (extra_files or {}).items():
        path = Path(seed) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    gitops.git("add", "-A", cwd=seed)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", "seed", cwd=seed)
    base = gitops.git("rev-parse", "HEAD", cwd=seed)
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canon)
    return canon, base, seed


def prepare_running_worker(env, *, task_id="t1", backend="local",
                           grant=LOCAL_GRANT, role="worker",
                           allowed_paths=("src/x.py",), checks=(),
                           criteria=("AC-1",), risk="normal", threats=None):
    _canon, base, _seed = make_canonical(env)
    env.runner.name = backend
    make_account(env, "w1", grants=[grant])
    make_task(env, task_id, selector=exact("w1"), role=role, backend=backend,
              base_sha=base, allowed_paths=allowed_paths, checks=checks,
              criteria=criteria)
    if risk != "normal":
        env.conn.execute("UPDATE tasks SET risk=? WHERE task_id=?",
                         (risk, task_id))
    if threats is not None:
        env.conn.execute("UPDATE tasks SET threats=? WHERE task_id=?",
                         (json.dumps(list(threats)), task_id))
    launched = do_tick(env, runners={backend: env.runner}).dispatched["launched"]
    assert len(launched) == 1
    att = attempt_row(env, launched[0])
    assert att["state"] == "running"
    assert att["backend"] == backend
    return att, base


def push_attempt_candidate(env, attempt_id, files, message="candidate"):
    workdir = os.path.join(env.data_dir, "workdirs", attempt_id)
    assert os.path.isdir(workdir)
    for name, content in files.items():
        path = os.path.join(workdir, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(content)
    gitops.git("add", "-A", cwd=workdir)
    gitops.git("-c", "user.email=w@t", "-c", "user.name=w",
               "commit", "-m", message, cwd=workdir)
    sha = gitops.git("rev-parse", "HEAD", cwd=workdir)
    gitops.git("push", "origin", f"HEAD:{gitops.attempt_ref(attempt_id)}",
               cwd=workdir)
    return sha


def inbox_report_path(env, attempt_id):
    return os.path.join(
        os.path.realpath(os.path.join(env.data_dir, "inbox", f"{attempt_id}.git")),
        "worker-report.json",
    )


def write_inbox_report(env, attempt_id, content):
    path = inbox_report_path(env, attempt_id)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    if isinstance(content, dict):
        content = json.dumps(content)
    with open(path, "w") as f:
        f.write(content)
    return path


def events_of_kind(conn, attempt_id, kind):
    rows = conn.execute(
        "SELECT payload, created_at FROM events WHERE attempt_id=?"
        " AND kind=? ORDER BY event_id",
        (attempt_id, kind)).fetchall()
    return [(json.loads(r["payload"]), float(r["created_at"])) for r in rows]


def candidate_events(conn, attempt_id):
    return [(payload["sha"], created_at)
            for payload, created_at in events_of_kind(
                conn, attempt_id, "attempt.candidate_seen")]


def submission_rows(conn, attempt_id):
    return conn.execute(
        "SELECT * FROM submissions WHERE attempt_id=?", (attempt_id,)
    ).fetchall()


def verified_rows(conn, attempt_id):
    return conn.execute(
        "SELECT * FROM events WHERE attempt_id=? AND kind IN"
        " ('submission.verified','submission.rejected')",
        (attempt_id,)).fetchall()


def report_for(att, candidate_sha, *, extra=None, **overrides):
    doc = {
        "schema_version": 1,
        "project_id": "p1",
        "task_id": att["task_id"],
        "task_revision": f"{att['task_id']}-r{att['task_revision']}",
        "attempt_id": att["attempt_id"],
        "candidate_sha": candidate_sha,
        "changed_files": [{"path": "src/x.py", "change": "modified"}],
        "ac_map": [{"criterion_id": "AC-1", "code": ["src/x.py"],
                    "tests": ["tests/test_m27_auto.py"]}],
        "checks": [{"spec": "chk@1", "exit_status": 0, "status": "pass"}],
        "risks": [],
    }
    doc.update(overrides)
    if extra:
        doc.update(extra)
    return doc


def finish_fake_runner(env, att, output):
    handle = att["external_handle"]
    state = env.runner._load()
    state["handles"][handle].update(status="finished", output=output)
    env.runner._save(state)


@pytest.mark.unit
def test_ac1_no_submit_before_grace_then_submit_and_stop_after_grace(env):
    """AC-1/AC-2/T3: first sighting starts a 120s grace; only its expiry
    validates the M27C report, submits with report+digest, and runs
    post-submit stop_attempt before verifying on the next tick."""
    att, _base = prepare_running_worker(env)
    sha = push_attempt_candidate(env, att["attempt_id"],
                                 {"src/x.py": "x = 1\n"})
    doc = report_for(att, sha)
    write_inbox_report(env, att["attempt_id"], doc)

    seen_tick = do_tick(env)
    assert candidate_events(env.conn, att["attempt_id"]) == [
        (sha, env.clock.now())]
    assert seen_tick.collected[-1]["candidate_seen"] == sha
    assert submission_rows(env.conn, att["attempt_id"]) == []

    env.clock.advance(CANDIDATE_GRACE_S - 1)
    waiting_tick = do_tick(env)
    assert waiting_tick.submitted == []
    assert waiting_tick.collected[-1]["candidate_waiting"] == sha
    assert submission_rows(env.conn, att["attempt_id"]) == []
    assert len(candidate_events(env.conn, att["attempt_id"])) == 1

    env.clock.advance(1)
    stop_tick = do_tick(env)
    assert stop_tick.submitted == [f"sub-{att['attempt_id']}"]
    assert stop_tick.verified == []
    entry = stop_tick.collected[-1]
    assert entry["candidate_submitted"] == sha
    assert entry["post_submit_state"] == "submitted"
    sub = submission_rows(env.conn, att["attempt_id"])
    assert len(sub) == 1
    assert sub[0]["idempotency_key"] == f"autopilot-{att['attempt_id']}"
    assert sub[0]["candidate_sha"] == sha
    validated = outputs.parse_worker_report(json.dumps(doc)).doc
    assert sub[0]["report_digest"] == scheduler.packet_digest(validated)
    assert json.loads(sub[0]["report_json"]) == validated
    assert attempt_row(env, att["attempt_id"])["state"] == "submitted"
    assert env.runner.inspect(att["external_handle"])["status"] == "cancelled"
    assert free_account_slots(env, "w1") == 1

    verified = do_tick(env)
    assert len(verified.verified) == 1
    assert verified.verified[0]["problems"] == []
    assert attempt_row(env, att["attempt_id"])["state"] == "completed"


@pytest.mark.unit
def test_ac1_changed_sha_restarts_grace(env):
    """AC-1: a replacement candidate restarts grace; the old SHA's elapsed
    time never submits the replacement early."""
    att, _base = prepare_running_worker(env)
    sha1 = push_attempt_candidate(env, att["attempt_id"],
                                  {"src/x.py": "x = 1\n"}, "first")
    do_tick(env)
    first_seen_at = candidate_events(env.conn, att["attempt_id"])[0][1]

    env.clock.advance(CANDIDATE_GRACE_S - 20)
    sha2 = push_attempt_candidate(env, att["attempt_id"],
                                  {"src/x.py": "x = 2\n"}, "second")
    write_inbox_report(env, att["attempt_id"], report_for(att, sha2))
    changed_tick = do_tick(env)
    assert changed_tick.submitted == []
    assert candidate_events(env.conn, att["attempt_id"]) == [
        (sha1, first_seen_at), (sha2, env.clock.now())]

    env.clock.advance(CANDIDATE_GRACE_S - 1)
    assert do_tick(env).submitted == []
    env.clock.advance(1)
    final_tick = do_tick(env)
    assert final_tick.submitted == [f"sub-{att['attempt_id']}"]
    submitted_row = submission_rows(env.conn, att["attempt_id"])[0]
    assert submitted_row["candidate_sha"] == sha2


@pytest.mark.unit
def test_ac1_vanished_ref_clears_grace_and_repush_restarts_grace(env):
    """AC-1: deleting the pushed candidate ref clears the sighting so a later
    re-push of the same SHA starts a fresh 120s grace period."""
    att, _base = prepare_running_worker(env)
    sha = push_attempt_candidate(env, att["attempt_id"],
                                 {"src/x.py": "x = 1\n"})
    write_inbox_report(env, att["attempt_id"], report_for(att, sha))
    do_tick(env)
    t0 = env.clock.now()
    assert candidate_events(env.conn, att["attempt_id"]) == [(sha, t0)]

    env.clock.advance(60)
    workdir = os.path.join(env.data_dir, "workdirs", att["attempt_id"])
    gitops.git("push", "origin", f":{gitops.attempt_ref(att['attempt_id'])}",
               cwd=workdir)

    cleared = do_tick(env)
    assert cleared.submitted == []
    assert cleared.collected == [{
        "attempt_id": att["attempt_id"],
        "task_id": att["task_id"],
        "role": "worker",
        "candidate_cleared": sha,
    }]
    assert len(events_of_kind(
        env.conn, att["attempt_id"], "attempt.candidate_cleared")) == 1

    # Staying vanished is idempotent (no duplicate cleared events).
    env.clock.advance(10)
    still_gone = do_tick(env)
    assert still_gone.collected == []
    assert len(events_of_kind(
        env.conn, att["attempt_id"], "attempt.candidate_cleared")) == 1

    # Re-push the same SHA well past t0 + CANDIDATE_GRACE_S: must restart grace.
    env.clock.advance(90)
    gitops.git("push", "origin", f"HEAD:{gitops.attempt_ref(att['attempt_id'])}",
               cwd=workdir)
    reseen = do_tick(env)
    t1 = env.clock.now()
    assert reseen.submitted == []
    assert reseen.collected[-1]["candidate_seen"] == sha
    assert candidate_events(env.conn, att["attempt_id"]) == [
        (sha, t0), (sha, t1)]

    env.clock.advance(CANDIDATE_GRACE_S - 1)
    assert do_tick(env).submitted == []
    env.clock.advance(1)
    submitted = do_tick(env)
    assert submitted.submitted == [f"sub-{att['attempt_id']}"]


@pytest.mark.unit
def test_ac1_restart_preserves_grace_and_submission_idempotency(env):
    """AC-1/AC-4: sighting events and runner state survive coordinator restart;
    repeat ticks neither restart the grace clock nor duplicate the receipt."""
    att, _base = prepare_running_worker(env)
    sha = push_attempt_candidate(env, att["attempt_id"],
                                 {"src/x.py": "x = 1\n"})
    write_inbox_report(env, att["attempt_id"], report_for(att, sha))
    do_tick(env)
    first_seen_at = candidate_events(env.conn, att["attempt_id"])[0][1]
    env.conn.close()

    conn2 = connect(env.data_dir)
    runner2 = FakeRunner(env.runner.state_path)
    runner2.name = "local"
    env.clock.advance(CANDIDATE_GRACE_S - 1)
    waiting = do_tick(env, conn=conn2, runner=runner2)
    assert waiting.submitted == []
    assert candidate_events(conn2, att["attempt_id"]) == [(sha, first_seen_at)]

    env.clock.advance(1)
    submitted = do_tick(env, conn=conn2, runner=runner2)
    assert submitted.submitted == [f"sub-{att['attempt_id']}"]
    assert len(submission_rows(conn2, att["attempt_id"])) == 1

    again = do_tick(env, conn=conn2, runner=runner2)
    assert again.submitted == []
    assert len(submission_rows(conn2, att["attempt_id"])) == 1
    assert candidate_events(conn2, att["attempt_id"]) == [(sha, first_seen_at)]
    conn2.close()


@pytest.mark.unit
@pytest.mark.parametrize("case", [
    "missing",
    "symlink_secret",
    "secret_shaped",
    "unparsable",
    "schema_invalid",
    "binding_mismatch_attempt",
    "binding_mismatch_sha",
])
def test_ac2_missing_or_invalid_report_skips_once_per_sha_and_keeps_running(
        env, tmp_path, monkeypatch, case):
    """AC-2/T2: missing, hostile, secret-shaped, invalid, or misbound reports
    record attempt.auto_submit_skipped once per SHA without submitting or
    stopping the running worker; a later valid report submits normally."""
    att, _base = prepare_running_worker(env)
    sha = push_attempt_candidate(env, att["attempt_id"],
                                 {"src/x.py": "x = 1\n"})
    auth_dir = tmp_path / "auth-home"
    auth_dir.mkdir(exist_ok=True)
    secret_file = auth_dir / "token"
    secret_file.write_text("TOP-SECRET-TOKEN-VALUE")
    # _install_no_secret_read_guard calls os.path.realpath() on os.open paths,
    # which eagerly resolves symlinks even though read_worker_report passes
    # O_NOFOLLOW and gets ELOOP before ever opening the target.
    if case != "symlink_secret":
        _install_no_secret_read_guard(
            monkeypatch, [os.path.join(env.data_dir, "logs"), str(auth_dir)])

    rpath = inbox_report_path(env, att["attempt_id"])
    secret_literal = "sk-0123456789abcdef"
    if case == "missing":
        pass
    elif case == "symlink_secret":
        os.symlink(secret_file, rpath)
    elif case == "secret_shaped":
        write_inbox_report(env, att["attempt_id"],
                           report_for(att, sha, summary=secret_literal))
    elif case == "unparsable":
        write_inbox_report(env, att["attempt_id"], "{not strict json")
    elif case == "schema_invalid":
        bad = report_for(att, sha)
        bad.pop("changed_files")
        write_inbox_report(env, att["attempt_id"], bad)
    elif case == "binding_mismatch_attempt":
        write_inbox_report(env, att["attempt_id"],
                           report_for(att, sha, attempt_id="other-att"))
    elif case == "binding_mismatch_sha":
        write_inbox_report(env, att["attempt_id"],
                           report_for(att, "0" * 40))

    do_tick(env)
    env.clock.advance(CANDIDATE_GRACE_S)
    tick1 = do_tick(env)
    assert tick1.submitted == []
    assert "auto_submit_skipped" in tick1.collected[-1]
    skipped = events_of_kind(
        env.conn, att["attempt_id"], "attempt.auto_submit_skipped")
    assert len(skipped) == 1
    assert skipped[0][0]["sha"] == sha
    assert skipped[0][0]["reason"]
    assert secret_literal not in json.dumps(skipped)
    assert "TOP-SECRET-TOKEN-VALUE" not in json.dumps(skipped)
    assert attempt_row(env, att["attempt_id"])["state"] == "running"
    assert env.runner.inspect(att["external_handle"])["status"] == "running"
    assert free_account_slots(env, "w1") == 0

    # Second tick on the same SHA emits no duplicate skip event.
    env.clock.advance(10)
    tick2 = do_tick(env)
    assert tick2.submitted == []
    assert tick2.collected == []
    assert len(events_of_kind(
        env.conn, att["attempt_id"], "attempt.auto_submit_skipped")) == 1

    # Pushing a new SHA without a valid report skips once for that new SHA too.
    if case == "missing":
        sha2 = push_attempt_candidate(env, att["attempt_id"],
                                      {"src/x.py": "x = 2\n"}, "second")
        do_tick(env)
        env.clock.advance(CANDIDATE_GRACE_S)
        tick_sha2 = do_tick(env)
        assert tick_sha2.submitted == []
        assert "auto_submit_skipped" in tick_sha2.collected[-1]
        skipped2 = events_of_kind(
            env.conn, att["attempt_id"], "attempt.auto_submit_skipped")
        assert [item[0]["sha"] for item in skipped2] == [sha, sha2]
        sha = sha2

    # Once the worker writes a valid bound report (replacing any symlink), it submits.
    if os.path.lexists(rpath):
        os.unlink(rpath)
    doc = report_for(att, sha)
    write_inbox_report(env, att["attempt_id"], doc)
    tick3 = do_tick(env)
    assert tick3.submitted == [f"sub-{att['attempt_id']}"]
    assert attempt_row(env, att["attempt_id"])["state"] == "submitted"
    assert env.runner.inspect(att["external_handle"])["status"] == "cancelled"
    assert free_account_slots(env, "w1") == 1


@pytest.mark.unit
def test_ac2_tier_a_requires_valid_threat_map_and_submits_it(env):
    """AC-2/T2: tier-A tasks require a valid threat_map; missing threat_map
    skips once per SHA without stopping, and valid threat_map submits it."""
    att, _base = prepare_running_worker(
        env, risk="A", threats=["T1", "T2"])
    sha = push_attempt_candidate(env, att["attempt_id"],
                                 {"src/x.py": "x = 1\n"})
    write_inbox_report(env, att["attempt_id"], report_for(att, sha))

    do_tick(env)
    env.clock.advance(CANDIDATE_GRACE_S)
    skipped_tick = do_tick(env)
    assert skipped_tick.submitted == []
    assert "threat_map" in skipped_tick.collected[-1]["auto_submit_skipped"]
    assert attempt_row(env, att["attempt_id"])["state"] == "running"
    assert env.runner.inspect(att["external_handle"])["status"] == "running"
    assert len(events_of_kind(
        env.conn, att["attempt_id"], "attempt.auto_submit_skipped")) == 1

    # Second tick without updating report does not duplicate skip event.
    env.clock.advance(5)
    assert "threat_map" in do_tick(env).collected[-1]["auto_submit_skipped"]
    assert len(events_of_kind(
        env.conn, att["attempt_id"], "attempt.auto_submit_skipped")) == 1

    # Writing valid threat_map lets auto-submit succeed with the full report.
    threat_map = {
        "T1": "mitigated: src/x.py:1; test: test_ac2",
        "T2": "n/a: no report secrets",
    }
    doc = report_for(att, sha, threat_map=threat_map)
    write_inbox_report(env, att["attempt_id"], doc)
    submitted = do_tick(env)
    assert submitted.submitted == [f"sub-{att['attempt_id']}"]
    sub = submission_rows(env.conn, att["attempt_id"])[0]
    validated = outputs.parse_worker_report(json.dumps(doc)).doc
    assert json.loads(sub["report_json"])["threat_map"] == threat_map
    assert sub["report_digest"] == scheduler.packet_digest(validated)


@pytest.mark.unit
def test_d302_f2_missing_report_then_invalid_threat_map_same_sha(env):
    att, _ = prepare_running_worker(env, risk="A", threats=["T1", "T2"])
    sha = push_attempt_candidate(env, att["attempt_id"], {"src/x.py": "x = 1\n"})
    do_tick(env)
    env.clock.advance(CANDIDATE_GRACE_S)
    missing = do_tick(env)
    assert "missing" in missing.collected[-1]["auto_submit_skipped"]
    write_inbox_report(env, att["attempt_id"], report_for(att, sha))
    for _ in range(2):
        tick = do_tick(env)
        assert "threat_map" in tick.collected[-1]["auto_submit_skipped"]
        assert tick.submitted == []
        assert attempt_row(env, att["attempt_id"])["state"] == "running"
        assert env.runner.inspect(att["external_handle"])["status"] == "running"
    skips = events_of_kind(env.conn, att["attempt_id"], "attempt.auto_submit_skipped")
    assert len(skips) == 2
    assert all(item[0]["sha"] == sha for item in skips)
    assert "missing" in skips[0][0]["reason"]
    assert "threat_map" in skips[1][0]["reason"]


@pytest.mark.unit
def test_ac2_stale_fence_is_reported_without_submission_or_stop(env):
    """AC-2/T1: scheduler fence authority is unchanged; a stale attempt gets a
    tick-report error, stays running, and stop_attempt is not invoked."""
    att, _base = prepare_running_worker(env)
    sha = push_attempt_candidate(env, att["attempt_id"],
                                 {"src/x.py": "x = 1\n"})
    write_inbox_report(env, att["attempt_id"], report_for(att, sha))
    do_tick(env)
    env.conn.execute(
        "UPDATE tasks SET active_fence=active_fence+1 WHERE task_id=?",
        (att["task_id"],))

    env.clock.advance(CANDIDATE_GRACE_S)
    report = do_tick(env)
    entry = report.collected[-1]
    assert "stale fence" in entry["submit_error"]
    assert report.submitted == []
    assert submission_rows(env.conn, att["attempt_id"]) == []
    assert attempt_row(env, att["attempt_id"])["state"] == "running"
    assert env.runner.inspect(att["external_handle"])["status"] == "running"


@pytest.mark.unit
def test_ac2_d301_normal_and_auto_submission_rows_match(env):
    """D-301: identical attempt and report yield identical submission rows."""
    att, _base = prepare_running_worker(env)
    sha = push_attempt_candidate(env, att["attempt_id"],
                                 {"src/x.py": "x = 1\n"})
    doc = report_for(att, sha)
    write_inbox_report(env, att["attempt_id"], doc)
    # Fork the coordinator database before either path handles the report;
    # both branches retain the same attempt, fence, timestamp and inbox.
    fork = sqlite3.connect(os.path.join(env.data_dir, "parity-test.sqlite"),
                           isolation_level=None)
    fork.row_factory = sqlite3.Row
    env.conn.backup(fork)
    try:
        do_tick(env)
        env.clock.advance(CANDIDATE_GRACE_S)
        assert do_tick(env).submitted == [f"sub-{att['attempt_id']}"]
        auto_row = dict(submission_rows(env.conn, att["attempt_id"])[0])

        finish_fake_runner(env, att, json.dumps(doc))
        assert do_tick(env, conn=fork).submitted == [f"sub-{att['attempt_id']}"]
        normal_row = dict(submission_rows(fork, att["attempt_id"])[0])
        assert auto_row == normal_row
    finally:
        fork.close()


@pytest.mark.unit
def test_ac2_scope_rules_still_reject_out_of_scope_candidate(env):
    """AC-2/T1 (D-301): the shared verifier rejects an out-of-scope
    candidate on the tick after auto-submission."""
    att, _base = prepare_running_worker(env)
    sha = push_attempt_candidate(env, att["attempt_id"], {"evil.py": "bad = 1\n"})
    write_inbox_report(env, att["attempt_id"], report_for(att, sha))
    do_tick(env)
    env.clock.advance(CANDIDATE_GRACE_S)
    submitted = do_tick(env)
    assert submitted.submitted == [f"sub-{att['attempt_id']}"]

    verified = do_tick(env)
    assert len(verified.verified) == 1
    assert verified.verified[0]["problems"] == ["out-of-scope:evil.py"]
    assert attempt_row(env, att["attempt_id"])["state"] == "failed"
    rejected = env.conn.execute(
        "SELECT payload FROM events WHERE kind='submission.rejected'"
        " AND attempt_id=?", (att["attempt_id"],)).fetchone()
    assert "out-of-scope:evil.py" in rejected["payload"]


@pytest.mark.unit
@pytest.mark.parametrize("backend,grant", [
    ("acpx", ACPX_GRANT),
    ("fake", FAKE_GRANT),
])
def test_ac3_non_local_backends_untouched(env, backend, grant):
    """AC-3/T3: non-local running workers never enter candidate auto-submit."""
    att, _base = prepare_running_worker(env, backend=backend, grant=grant)
    inbox = os.path.join(env.data_dir, "inbox", f"{att['attempt_id']}.git")
    assert os.path.isdir(inbox)
    sha = push_attempt_candidate(env, att["attempt_id"],
                                 {"src/x.py": "x = 1\n"})
    write_inbox_report(env, att["attempt_id"], report_for(att, sha))

    runners = {backend: env.runner}
    rep1 = do_tick(env, runners=runners)
    env.clock.advance(CANDIDATE_GRACE_S + 10)
    rep2 = do_tick(env, runners=runners)

    assert rep1.collected == [] and rep2.collected == []
    assert rep1.submitted == [] and rep2.submitted == []
    assert candidate_events(env.conn, att["attempt_id"]) == []
    assert submission_rows(env.conn, att["attempt_id"]) == []
    assert attempt_row(env, att["attempt_id"])["state"] == "running"
    assert env.runner.inspect(att["external_handle"])["status"] == "running"


@pytest.mark.unit
def test_ac3_running_critic_candidate_ref_is_ignored(env):
    """AC-3: auto-submit is worker-only; a running local critic with a ref
    and file in its inbox is not seen, submitted, or stopped."""
    att, _base = prepare_running_worker(
        env, task_id="critic-t", role="critic", grant=CRITIC_GRANT)
    sha = push_attempt_candidate(env, att["attempt_id"],
                                 {"src/x.py": "x = 1\n"})
    write_inbox_report(env, att["attempt_id"], report_for(att, sha))

    do_tick(env)
    env.clock.advance(CANDIDATE_GRACE_S + 10)
    report = do_tick(env)
    assert report.collected == []
    assert report.submitted == []
    assert candidate_events(env.conn, att["attempt_id"]) == []
    assert submission_rows(env.conn, att["attempt_id"]) == []
    assert env.runner.inspect(att["external_handle"])["status"] == "running"


@pytest.mark.unit
def test_ac3_finished_worker_still_uses_final_report_path(env):
    """AC-3: a worker that exits normally follows the old completed-worker
    path with no candidate_seen grace state."""
    att, _base = prepare_running_worker(env)
    sha = push_attempt_candidate(env, att["attempt_id"],
                                 {"src/x.py": "x = 1\n"})
    finish_fake_runner(env, att, json.dumps(report_for(att, sha)))

    report = do_tick(env)
    assert report.collected == [{
        "attempt_id": att["attempt_id"], "task_id": att["task_id"],
        "role": "worker", "candidate_sha": sha}]
    assert report.submitted == [f"sub-{att['attempt_id']}"]
    assert candidate_events(env.conn, att["attempt_id"]) == []
    assert len(verified_rows(env.conn, att["attempt_id"])) == 1


@pytest.mark.unit
def test_ac3_unproven_post_submit_stop_is_reported_as_quarantined(
        env, monkeypatch):
    """AC-3/T3: stop_attempt remains the only termination mechanism; unproven
    termination leaves the attempt quarantined with slots held."""
    att, _base = prepare_running_worker(env)
    sha = push_attempt_candidate(env, att["attempt_id"],
                                 {"src/x.py": "x = 1\n"})
    write_inbox_report(env, att["attempt_id"], report_for(att, sha))
    do_tick(env)

    def fail_cancel(_handle):
        raise RuntimeError("cancel transport unavailable")

    monkeypatch.setattr(env.runner, "cancel", fail_cancel)

    env.clock.advance(CANDIDATE_GRACE_S)
    report = do_tick(env)
    assert report.submitted == [f"sub-{att['attempt_id']}"]
    entry = report.collected[-1]
    assert entry["post_submit_state"] == "quarantined"
    assert entry["post_submit_stop"] == "quarantined"
    assert attempt_row(env, att["attempt_id"])["state"] == "quarantined"
    assert free_account_slots(env, "w1") == 0
    quarantined = env.conn.execute(
        "SELECT payload FROM events WHERE kind='attempt.quarantined'"
        " AND attempt_id=? ORDER BY event_id DESC LIMIT 1",
        (att["attempt_id"],)).fetchone()
    assert json.loads(quarantined["payload"])["prior_state"] == "submitted"


@pytest.mark.unit
def test_ac4_crash_between_submit_and_stop_reconciles_idempotently(
        env, monkeypatch):
    """AC-4/T4: if coordinator dies between submit_candidate and stop_attempt,
    the next tick finds the submitted live local attempt and finishes post-submit
    stop_attempt idempotently across ticks and restart."""
    att, _base = prepare_running_worker(env)
    sha = push_attempt_candidate(env, att["attempt_id"],
                                 {"src/x.py": "x = 1\n"})
    write_inbox_report(env, att["attempt_id"], report_for(att, sha))
    do_tick(env)
    env.clock.advance(CANDIDATE_GRACE_S)

    with monkeypatch.context() as mp:
        def crash_stop(*_args, **_kwargs):
            raise RuntimeError("simulated coordinator crash before stop")

        mp.setattr(scheduler, "stop_attempt", crash_stop)
        with pytest.raises(RuntimeError, match="simulated coordinator crash"):
            do_tick(env)

    # Post-crash state: submitted, runner still live, slots still held.
    assert attempt_row(env, att["attempt_id"])["state"] == "submitted"
    assert len(submission_rows(env.conn, att["attempt_id"])) == 1
    assert env.runner.inspect(att["external_handle"])["status"] == "running"
    assert free_account_slots(env, "w1") == 0
    env.conn.close()

    # Coordinator restarts and runs recovery tick.
    conn2 = connect(env.data_dir)
    env2 = SimpleNamespace(conn=conn2)
    runner2 = FakeRunner(env.runner.state_path)
    runner2.name = "local"
    recovered = do_tick(env, conn=conn2, runner=runner2)
    assert runner2.inspect(att["external_handle"])["status"] == "cancelled"
    assert free_account_slots(env2, "w1") == 1
    stopped_events = events_of_kind(
        conn2, att["attempt_id"], "attempt.stopped")
    assert len(stopped_events) == 1
    assert stopped_events[0][0]["post_submit"] is True
    assert recovered.collected == [{
        "attempt_id": att["attempt_id"],
        "task_id": att["task_id"],
        "role": "worker",
        "post_submit_reconciled": True,
        "post_submit_state": "submitted",
    }]
    assert len(recovered.verified) == 1
    assert attempt_row(env2, att["attempt_id"])["state"] == "completed"

    # Idempotent across repeat ticks and another restart.
    repeat = do_tick(env, conn=conn2, runner=runner2)
    assert repeat.collected == []
    assert repeat.submitted == []
    assert repeat.verified == []
    assert len(events_of_kind(
        conn2, att["attempt_id"], "attempt.stopped")) == 1
    assert scheduler.status(conn2, "p1")["legacy_warnings"] == []
    conn2.close()


@pytest.mark.unit
def test_ac4_crash_recovery_stays_idempotent_while_submitted(env):
    """AC-4/T4: T4 reconciliation is idempotent across ticks even while the
    attempt remains in 'submitted' (e.g., before canonical verification)."""
    att, _base = prepare_running_worker(env)
    sha = push_attempt_candidate(env, att["attempt_id"],
                                 {"src/x.py": "x = 1\n"})
    doc = report_for(att, sha)
    scheduler.submit_candidate(
        env.conn, attempt_id=att["attempt_id"], candidate_sha=sha,
        idempotency_key=f"autopilot-{att['attempt_id']}",
        report_digest=scheduler.packet_digest(doc), report=doc,
        now=env.clock.now(), runner=env.runner)
    assert attempt_row(env, att["attempt_id"])["state"] == "submitted"
    assert free_account_slots(env, "w1") == 0

    canon_dir = os.path.join(env.data_dir, "repos", "p1.git")
    shutil.rmtree(canon_dir)
    rec1 = do_tick(env)
    assert rec1.collected[-1]["post_submit_reconciled"] is True
    assert attempt_row(env, att["attempt_id"])["state"] == "submitted"
    assert env.runner.inspect(att["external_handle"])["status"] == "cancelled"
    assert free_account_slots(env, "w1") == 1

    rec2 = do_tick(env)
    assert rec2.collected == []
    assert len(events_of_kind(
        env.conn, att["attempt_id"], "attempt.stopped")) == 1


@pytest.mark.unit
def test_ac4_crash_recovery_unproven_termination_leaves_quarantined(
        env, monkeypatch):
    """AC-4/T4: unproven termination during T4 recovery leaves the attempt
    quarantined with slots held and does not re-try cancel in a loop."""
    att, _base = prepare_running_worker(env)
    sha = push_attempt_candidate(env, att["attempt_id"],
                                 {"src/x.py": "x = 2\n"})
    doc = report_for(att, sha)
    scheduler.submit_candidate(
        env.conn, attempt_id=att["attempt_id"], candidate_sha=sha,
        idempotency_key=f"autopilot-{att['attempt_id']}",
        report_digest=scheduler.packet_digest(doc), report=doc,
        now=env.clock.now(), runner=env.runner)
    assert free_account_slots(env, "w1") == 0

    cancel_calls = 0

    def fail_cancel(_h):
        nonlocal cancel_calls
        cancel_calls += 1
        raise RuntimeError("cannot kill")

    monkeypatch.setattr(env.runner, "cancel", fail_cancel)
    rec1 = do_tick(env)
    assert rec1.collected[-1]["post_submit_stop"] == "quarantined"
    assert attempt_row(env, att["attempt_id"])["state"] == "quarantined"
    assert free_account_slots(env, "w1") == 0
    assert cancel_calls == 1

    rec2 = do_tick(env)
    assert rec2.collected == []
    assert attempt_row(env, att["attempt_id"])["state"] == "quarantined"
    assert free_account_slots(env, "w1") == 0
    assert cancel_calls == 1


def _systemd_user_bus_available():
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    if not runtime or not os.path.exists(os.path.join(runtime, "bus")):
        return False
    try:
        proc = subprocess.run(["systemctl", "--user", "is-system-running"],
                              capture_output=True, text=True, timeout=3)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode in (0, 1) and proc.stdout.strip() in {
        "running", "degraded", "starting", "initializing", "maintenance"}


requires_systemd_user = pytest.mark.skipif(
    not (shutil.which("bwrap") and shutil.which("systemd-run")
         and shutil.which("systemctl") and _systemd_user_bus_available()),
    reason="real LocalRunner integration requires bwrap and a user systemd bus")


_INTEGRATION_WORKER = r'''
import json
import os
import subprocess
import time

def run(*args):
    subprocess.run(list(args), check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def main():
    packet = json.loads(os.environ["SCOPEPILOT_PACKET"])
    report_path = os.environ["SCOPEPILOT_REPORT_PATH"]
    os.makedirs("src", exist_ok=True)
    with open("src/x.py", "w") as f:
        f.write("x = 1\n")
    run("git", "add", "src/x.py")
    run("git", "-c", "user.email=w@t", "-c", "user.name=w",
        "commit", "-m", "candidate")
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    run("git", "push", "origin", "HEAD:" + packet["candidate_ref"])
    report = {
        "schema_version": 1,
        "project_id": packet["project_id"],
        "task_id": packet["task_id"],
        "task_revision": "%s-r%s" % (packet["task_id"], packet["task_revision"]),
        "attempt_id": packet["attempt_id"],
        "candidate_sha": sha,
        "changed_files": [{"path": "src/x.py", "change": "added"}],
        "ac_map": [{"criterion_id": "AC-1", "code": ["src/x.py"],
                    "tests": ["tests/test_m27_auto.py"]}],
        "checks": [],
        "risks": [],
    }
    tmp = report_path + ".tmp"
    with open(tmp, "w") as f:
        f.write(json.dumps(report))
    os.replace(tmp, report_path)
    time.sleep(600)

if __name__ == "__main__":
    main()
'''


@pytest.mark.integration
@requires_systemd_user
def test_ac6_real_localrunner_writes_report_pushes_sleeps_is_stopped_and_verified(
        env, tmp_path, monkeypatch):
    """AC-6: a real sandboxed LocalRunner worker writes a valid M27C report,
    commits/pushes a candidate, and sleeps; ticks reach submitted with the
    process terminated with proof, and the next tick records the check result."""
    verifier.define_check(
        env.conn, project_id="p1", check_id="m27-smoke", version=1,
        argv=["/bin/sh", "-c", "test -f src/x.py"], now=env.clock.now())
    _canon, base, _seed = make_canonical(
        env, extra_files={"fake_worker.py": _INTEGRATION_WORKER})
    make_account(env, "w1", grants=[LOCAL_GRANT])
    python = ("/usr/bin/python3" if os.path.exists("/usr/bin/python3")
              else sys.executable)
    env.conn.execute("UPDATE accounts SET launcher=? WHERE account_id='w1'",
                     (f"{python} fake_worker.py",))
    make_task(env, "t1", selector=exact("w1"), backend="local",
              base_sha=base, allowed_paths=("src/x.py",),
              checks=("m27-smoke@1",), criteria=("AC-1",))
    runner = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))

    auth_dir = tmp_path / "auth-home"
    auth_dir.mkdir()
    (auth_dir / "token").write_text("fixture-auth-token")
    _install_no_secret_read_guard(
        monkeypatch, [os.path.join(env.data_dir, "logs"), str(auth_dir)])

    launched = do_tick(env, runner=runner).dispatched["launched"]
    assert len(launched) == 1
    att = attempt_row(env, launched[0])
    handle = att["external_handle"]
    inbox = os.path.join(env.data_dir, "inbox", f"{att['attempt_id']}.git")
    report_path = os.path.join(os.path.realpath(inbox), "worker-report.json")
    sha = None
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        sha = gitops.rev_parse_or_none(
            inbox, gitops.attempt_ref(att["attempt_id"]))
        if sha is not None and os.path.isfile(report_path):
            break
        if runner.inspect(handle)["status"] != "running":
            pytest.fail(
                f"worker exited before pushing/writing report: "
                f"{runner.collect(handle)}")
        time.sleep(0.05)
    if sha is None or not os.path.isfile(report_path):
        runner.cancel(handle)
        pytest.fail("worker never pushed candidate ref and worker report")
    assert runner.inspect(handle)["status"] == "running"

    try:
        seen = do_tick(env, runner=runner)
        assert seen.collected[-1]["candidate_seen"] == sha
        assert seen.submitted == []

        env.clock.advance(CANDIDATE_GRACE_S)
        submitted = do_tick(env, runner=runner)
        assert submitted.submitted == [f"sub-{att['attempt_id']}"]
        assert submitted.verified == []
        entry = submitted.collected[-1]
        assert entry["post_submit_state"] == "submitted"
        current = attempt_row(env, att["attempt_id"])
        assert current["state"] == "submitted"
        sub = submission_rows(env.conn, att["attempt_id"])[0]
        assert sub["report_digest"]
        assert json.loads(sub["report_json"])["candidate_sha"] == sha
        assert runner.inspect(handle)["status"] in ("exited", "cancelled")
        assert runner.collect(handle)["status"] == "cancelled"
        proven, reason = scheduler._local_attempt_termination_proven(
            env.conn, current, runner=runner)
        assert proven, reason
        assert free_account_slots(env, "w1") == 1

        verified = do_tick(env, runner=runner)
        assert len(verified.verified) == 1
        assert verified.verified[0]["problems"] == []
        assert len(verified.verified[0]["check_results"]) == 1
        result = env.conn.execute(
            "SELECT * FROM check_results WHERE result_id=?",
            (verified.verified[0]["check_results"][0],)).fetchone()
        assert result["check_id"] == "m27-smoke"
        assert result["sha"] == sha
        assert result["exit_status"] == 0
        assert attempt_row(env, att["attempt_id"])["state"] == "completed"
    finally:
        if runner.inspect(handle)["status"] == "running":
            runner.cancel(handle)
