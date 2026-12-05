"""M20 integration: threat gate, lessons, fallback, death diagnostics."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from scopepilot import accounts, contracts, lessons, scheduler
from scopepilot.autopilot import tick
from scopepilot.db import tx
from scopepilot.errors import Conflict
from scopepilot.outputs import classify_failure, parse_output
from scopepilot.policy import load_policy
from helpers import exact, make_account, make_project, make_task, pool, task_row, attempt_row

pytestmark = pytest.mark.integration
ROOT = Path(__file__).resolve().parents[1]
GRANT = ("p1", "worker", "fake")


def _policy(tmp_path, extra=""):
    path = tmp_path / "policy.toml"
    path.write_text("""spend_limit_usd = 0

[roles.worker]
mode = "pool"
name = "workers"
model = "free-model"
est_usd = 0
""" + extra + """
[tiers]
A = "critics"
B = "critics"
C = "none"
[caps]
agents = 10
[deadlines]
milestone = 8
task = 3
critic = 2

[models."free-model"]
paid = false
[models."backend-default"]
paid = false
""")
    return load_policy(str(path))


def _threat_map(ids=("T1", "T2", "T3", "T4", "T5", "T6", "T7", "T8")):
    return {tid: f"n/a: integration fixture {tid}" for tid in ids}


def _cli(args, cwd=ROOT):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "scopepilot", *args], cwd=cwd, env=env,
        text=True, capture_output=True, timeout=20)


def test_ac_t1_cli_task_add_and_threat_submission_gate(env):
    make_project(env)
    r = _cli(["--data-dir", env.data_dir, "task", "add", "--id", "ta",
              "--project", "p1", "--goal-rev", "G1", "--milestone-rev", "M1",
              "--outcome-id", "O1", "--role", "worker", "--backend", "fake",
              "--selector", json.dumps(exact("a1")), "--tier", "A",
              "--threats", "T3,T1"])
    assert r.returncode == 0, r.stderr
    row = task_row(env, "ta")
    assert row["risk"] == "A" and json.loads(row["threats"]) == ["T1", "T3"]

    make_account(env, "a1", grants=[GRANT])
    # convert the proposed row to the normal eligible fixture state
    env.conn.execute("UPDATE tasks SET status='eligible' WHERE task_id='ta'")
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner}, now=env.clock.now())
    att = out["launched"][0]
    with pytest.raises(Conflict, match="missing.*T1.*T3|T1.*T3"):
        scheduler.submit_candidate(
            env.conn, attempt_id=att, candidate_sha="c" * 40,
            idempotency_key="k-missing", report={"threat_map": {}},
            now=env.clock.now())
    assert env.conn.execute("SELECT COUNT(*) FROM submissions").fetchone()[0] == 0
    sid = scheduler.submit_candidate(
        env.conn, attempt_id=att, candidate_sha="c" * 40,
        idempotency_key="k-ok", report={"threat_map": _threat_map(("T1", "T3"))},
        now=env.clock.now())
    stored = env.conn.execute(
        "SELECT report_json FROM submissions WHERE submission_id=?", (sid,)).fetchone()[0]
    assert json.loads(stored)["threat_map"]["T1"].startswith("n/a:")


def test_ac_t1_packet_contains_checklist_and_tier_b_unaffected(env):
    make_account(env, "a1", grants=[GRANT])
    make_task(env, "ta", selector=exact("a1"))
    env.conn.execute("UPDATE tasks SET risk='A', threats='[]' WHERE task_id='ta'")
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner}, now=env.clock.now())
    att = attempt_row(env, out["launched"][0])
    packet = scheduler._launch_packet(env.conn, att)
    assert packet["threats"] == [f"T{i}" for i in range(1, 9)]
    assert "T8 Secrets" in packet["threat_checklist"]
    assert "threat_map" in packet["prompt"]

    make_account(env, "a2", grants=[GRANT])
    make_task(env, "tb", selector=exact("a2"))
    env.conn.execute("UPDATE tasks SET risk='B' WHERE task_id='tb'")
    # tier B has no digest-bound threat contract even before capacity is consumed
    task = task_row(env, "tb")
    with tx(env.conn):
        reserved, reason = scheduler.reserve(env.conn, task, now=env.clock.now())
    assert reason is None
    packet2 = scheduler._contract_fields(
        env.conn, task_row(env, "tb"), attempt_id=reserved["attempt_id"],
        account_id=reserved["account_id"], fence=reserved["fence"],
        deadline_at=reserved["deadline_at"])
    assert "threats" not in packet2 and "threat_checklist" not in packet2


def test_ac_l1_cli_lessons_and_packet_injection(env):
    r = _cli(["--data-dir", env.data_dir, "lesson", "add", "global lesson",
              "--tags", "process"])
    assert r.returncode == 0, r.stderr
    r = _cli(["--data-dir", env.data_dir, "lesson", "add", "scheduler lesson",
              "--paths", "scopepilot"])
    assert r.returncode == 0, r.stderr
    r = _cli(["--data-dir", env.data_dir, "lesson", "add", "other lesson",
              "--paths", "other"])
    assert r.returncode == 0, r.stderr
    listed = json.loads(_cli(["--data-dir", env.data_dir, "lesson", "list"]).stdout)
    assert [x["text"] for x in listed][:2] == ["other lesson", "scheduler lesson"]

    make_account(env, "a1", grants=[GRANT])
    make_task(env, "t1", selector=exact("a1"), allowed_paths=("scopepilot/scheduler.py",))
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner}, now=env.clock.now())
    att = attempt_row(env, out["launched"][0])
    digest_before = att["packet_digest"]
    lessons.add_lesson(env.conn, "late lesson", paths=["scopepilot"], now=env.clock.now())
    packet = scheduler._launch_packet(env.conn, att)  # digest still passes
    assert packet["packet_digest"] == digest_before
    texts = [x["text"] for x in packet["lessons"]]
    assert texts[:2] == ["scheduler lesson", "global lesson"]
    assert "late lesson" in texts
    assert "other lesson" not in texts
    assert "scheduler lesson" in packet["prompt"]


def test_ac_f1_quota_only_fallback_event_and_spend(env, tmp_path):
    pol = _policy(tmp_path, extra="""fallback = [
  {mode = "exact", account = "backup", model = "free-model", est_usd = 0},
]
""")
    make_account(env, "main", pools=("workers",), grants=[GRANT])
    make_account(env, "backup", grants=[GRANT])
    accounts.set_health(env.conn, "main", "cooldown", cooldown_until=env.clock.now() + 3600, now=env.clock.now())
    make_task(env, "t1", selector=pool("workers"))
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now(), policy=pol)
    assert len(out["launched"]) == 1
    att = attempt_row(env, out["launched"][0])
    assert att["account_id"] == "backup"
    ev = env.conn.execute(
        "SELECT payload FROM events WHERE kind='role.fallback' AND attempt_id=?",
        (att["attempt_id"],)).fetchone()
    assert ev is not None
    payload = json.loads(ev[0])
    assert payload["role"] == "worker"
    assert payload["primary"] == {"mode": "pool", "name": "workers"}
    assert payload["chosen"]["account"] == "backup"
    assert payload["quota_evidence"] == {"main": ["health-cooldown"]}
    sel = json.loads(att["account_selector"])
    assert sel["mode"] == "exact" and sel["id"] == "backup"
    assert sel["model"] == "free-model"
    # the task primary selector was not rewritten into the fallback
    assert json.loads(task_row(env, "t1")["account_selector"]) == pool("workers")


def test_ac_f1_capacity_and_empty_pool_never_fallback(env, tmp_path):
    pol = _policy(tmp_path, extra="""fallback = [
  {mode = "exact", account = "backup", model = "free-model", est_usd = 0},
]
""")
    make_account(env, "main", pools=("workers",), grants=[GRANT])
    make_account(env, "other", grants=[GRANT])
    make_account(env, "backup", grants=[GRANT])
    # occupy main's only slot so capacity-full is the true cause
    make_task(env, "holder", selector=exact("main"))
    first = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                    now=env.clock.now(), policy=pol)
    assert len(first["launched"]) == 1
    make_task(env, "t1", selector=pool("workers"))
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now(), policy=pol)
    assert out["launched"] == []
    assert out["waiting"] == [("t1", "pool-empty")]  # legacy collapse; importantly no fallback
    assert env.conn.execute("SELECT COUNT(*) FROM events WHERE kind='role.fallback'").fetchone()[0] == 0

    make_task(env, "t2", selector=pool("empty"))
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now(), policy=pol)
    assert ("t2", "pool-empty") in out["waiting"]


def test_ac_f1_paid_or_over_limit_fallback_is_spend_refused(env, tmp_path):
    pol = _policy(tmp_path, extra="""fallback = [
  {mode = "exact", account = "backup", model = "free-model", est_usd = 1},
]
""")
    make_account(env, "main", pools=("workers",), grants=[GRANT])
    make_account(env, "backup", grants=[GRANT])
    accounts.set_health(env.conn, "main", "cooldown",
                        cooldown_until=env.clock.now() + 3600,
                        now=env.clock.now())
    make_task(env, "t1", selector=pool("workers"))
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now(), policy=pol)
    assert out["launched"] == []
    assert out["waiting"] == [("t1", "spend-refused")]
    assert env.conn.execute("SELECT COUNT(*) FROM attempts").fetchone()[0] == 0
    assert env.conn.execute("SELECT COUNT(*) FROM events WHERE kind='role.fallback'").fetchone()[0] == 0


def test_ac_d1_classification_and_attempt_show(env):
    res = parse_output("worker", "not json")
    assert classify_failure(res, "quoted 429 rate limit", exit_code=0).error_class == "incorrect_result"
    assert classify_failure(res, "429 rate limit", exit_code=1).error_class == "quota"
    killed = classify_failure(res, "", exit_code=-15)
    assert killed.error_class == "killed" and not killed.counts_against_budget

    make_account(env, "a1", grants=[GRANT])
    make_task(env, "t1", selector=exact("a1"))
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner}, now=env.clock.now())
    att_id = out["launched"][0]
    handle = attempt_row(env, att_id)["external_handle"]
    state = env.runner._load()
    state["handles"][handle].update(status="finished", output="bad", log="", exit_code=-15)
    env.runner._save(state)
    tick(env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=load_policy())
    row = attempt_row(env, att_id)
    assert row["ended_at"] is not None and row["wall_seconds"] is not None
    assert row["exit_signal"] == "SIGTERM" and row["exit_code"] is None
    assert row["log_bytes"] == 0
    ev = env.conn.execute(
        "SELECT payload FROM events WHERE kind='attempt.failed' AND attempt_id=?",
        (att_id,)).fetchone()
    assert json.loads(ev[0])["error_class"] == "killed"
    r = _cli(["--data-dir", env.data_dir, "attempt", "show", att_id])
    assert r.returncode == 0, r.stderr
    shown = json.loads(r.stdout)
    assert shown["exit_signal"] == "SIGTERM"
    assert "wall_seconds" in shown and "log_bytes" in shown


def test_ac_d1_scheduler_quota_hygiene_uses_exit_status(env):
    def run_case(n, log, exit_code):
        aid = f"q{n}"
        make_account(env, aid, grants=[GRANT])
        make_task(env, f"tq{n}", selector=exact(aid))
        out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                      now=env.clock.now())
        att = out["launched"][0]
        handle = attempt_row(env, att)["external_handle"]
        state = env.runner._load()
        state["handles"][handle].update(
            status="finished", output="bad", log=log, exit_code=exit_code)
        env.runner._save(state)
        tick(env.conn, "p1", {"fake": env.runner}, now=env.clock.now(),
             policy=load_policy())
        payload = json.loads(env.conn.execute(
            "SELECT payload FROM events WHERE kind='attempt.failed'"
            " AND attempt_id=?", (att,)).fetchone()[0])
        return payload["error_class"]

    assert run_case(1, "worker quoted 429 rate limit in prose", 0) == "incorrect_result"
    assert run_case(2, "HTTP 429 rate limit exceeded", 1) == "quota"


def test_worker_network_isolation_policy_is_packet_bound(env):
    make_account(env, "a-net", grants=[GRANT])
    make_task(env, "t-net", selector=exact("a-net"))
    task = task_row(env, "t-net")
    with tx(env.conn):
        reserved, reason = scheduler.reserve(env.conn, task, now=env.clock.now())
    assert reason is None
    packet = scheduler._contract_fields(
        env.conn, task_row(env, "t-net"), attempt_id=reserved["attempt_id"],
        account_id=reserved["account_id"], fence=reserved["fence"],
        deadline_at=reserved["deadline_at"])
    assert packet["worker_network_isolation"] == "slirp4netns"

    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id='p1'",
        (json.dumps({"worker_network_isolation": "shared"}),))
    packet2 = scheduler._contract_fields(
        env.conn, task_row(env, "t-net"), attempt_id=reserved["attempt_id"],
        account_id=reserved["account_id"], fence=reserved["fence"],
        deadline_at=reserved["deadline_at"])
    assert packet2["worker_network_isolation"] == "shared"
    assert scheduler.packet_digest(packet2) != scheduler.packet_digest(packet)
