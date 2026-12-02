"""M20-FX3 tests: AC-F1 (F4) same-tick quota fallback & AC-T1 (F5) threat-map budget."""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from scopepilot import accounts, contracts, scheduler, threats
from scopepilot.autopilot import (
    _eligible_fallback_primary,
    _primary_pool_selector,
    tick,
    tick_all,
)
from scopepilot.db import tx
from scopepilot.errors import Conflict
from scopepilot.policy import load_policy
from scopepilot.runners import FakeRunner
from helpers import (
    attempt_row,
    exact,
    make_account,
    make_project,
    make_repo,
    make_task,
    pool,
    push_candidate,
    task_row,
)

ROOT = Path(__file__).resolve().parents[1]
GRANT = ("p1", "worker", "fake")
CGRANT = ("p1", "critic", "fake")


def _write_policy_file(path, *, spend_limit=0, extra_worker="", extra=""):
    path.write_text(
        f"""spend_limit_usd = {spend_limit}

[roles.worker]
mode = "pool"
name = "workers"
model = "free-model"
est_usd = 0
"""
        + extra_worker
        + """
[roles.critic]
mode = "pool"
name = "critics"
model = "free-model"
est_usd = 0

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

[models."paid-model"]
paid = true

[models."backend-default"]
paid = false
"""
        + extra
    )
    return path


def _policy(tmp_path, extra_worker="", extra=""):
    path = _write_policy_file(
        tmp_path / "policy.toml",
        spend_limit=0,
        extra_worker=extra_worker,
        extra=extra,
    )
    return load_policy(str(path))


def _run_cli(*args):
    cmd_env = dict(os.environ)
    cmd_env["PYTHONPATH"] = str(ROOT) + os.pathsep + cmd_env.get("PYTHONPATH", "")
    return subprocess.run(
        [sys.executable, "-m", "scopepilot", *args],
        cwd=ROOT,
        env=cmd_env,
        text=True,
        capture_output=True,
        timeout=20,
    )


def _finish(env, att, output, *, log="", exit_code=0, runner=None):
    target_runner = runner or env.runner
    handle = att["external_handle"]
    state = target_runner._load()
    state["handles"][handle].update(
        status="finished",
        output=output,
        log=log,
        exit_code=exit_code,
    )
    target_runner._save(state)


def _report_for(att, sha, **extra):
    doc = {
        "schema_version": 1,
        "project_id": "p1",
        "task_id": att["task_id"],
        "task_revision": f"{att['task_id']}-r{att['task_revision']}",
        "attempt_id": att["attempt_id"],
        "candidate_sha": sha,
        "changed_files": [{"path": "src/x.py", "change": "modified"}],
        "ac_map": [
            {
                "criterion_id": "AC-1",
                "code": ["src/x.py"],
                "tests": ["tests/test_x.py"],
            }
        ],
        "checks": [{"spec": "chk@1", "exit_status": 0, "status": "pass"}],
        "risks": [],
    }
    doc.update(extra)
    return doc


def _failed_events(env, attempt_id):
    return [
        json.loads(r["payload"])
        for r in env.conn.execute(
            "SELECT payload FROM events WHERE kind='attempt.failed'"
            " AND attempt_id=? ORDER BY event_id",
            (attempt_id,),
        ).fetchall()
    ]


# ---------------------------------------------------------------- Unit (F4/F5)


@pytest.mark.unit
def test_ac_f1_f4_unit_primary_pool_selector_and_fallback_eligibility(
    env, tmp_path
):
    pol = _policy(
        tmp_path,
        extra_worker="""fallback = [
  {mode = "exact", account = "backup", model = "free-model", est_usd = 0},
]
""",
    )
    make_account(env, "m1", pools=("workers",), grants=[GRANT])
    make_account(env, "m2", pools=("workers",), grants=[GRANT])
    make_account(env, "backup", grants=[GRANT])

    # Task that originated as exact never gets a primary pool selector or fallback.
    make_task(env, "t-exact", selector=exact("m1"))
    t_exact = task_row(env, "t-exact")
    assert _primary_pool_selector(env.conn, t_exact) is None
    assert (
        _eligible_fallback_primary(
            env.conn,
            t_exact,
            pol,
            project_id="p1",
            tried={"m1"},
            now=env.clock.now(),
        )
        is None
    )

    # Pool task recovers its original pool even after failover pinned exact("m2").
    make_task(env, "t-pool", selector=pool("workers"))
    with tx(env.conn):
        att1, reason = scheduler.reserve(
            env.conn, task_row(env, "t-pool"), now=env.clock.now(), policy=pol
        )
    assert reason is None
    assert scheduler.launch(env.conn, env.runner, att1, now=env.clock.now())
    scheduler.stop_attempt(
        env.conn,
        att1["attempt_id"],
        now=env.clock.now(),
        final_state="failed",
        runner=env.runner,
    )
    env.conn.execute(
        "UPDATE tasks SET account_selector=? WHERE task_id='t-pool'",
        (json.dumps(exact("m2")),),
    )
    recovered = _primary_pool_selector(env.conn, task_row(env, "t-pool"))
    assert recovered["mode"] == "pool" and recovered["name"] == "workers"

    # Capacity-full on m1 blocks fallback even if m2 is cooled down.
    env.conn.execute(
        "UPDATE tasks SET status='waiting' WHERE task_id IN ('t-exact', 't-pool')"
    )
    make_task(env, "holder", selector=exact("m1"))
    dispatched = scheduler.dispatch_pass(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=pol
    )
    assert len(dispatched["launched"]) == 1
    accounts.set_health(
        env.conn,
        "m2",
        "cooldown",
        cooldown_until=env.clock.now() + 3600,
        now=env.clock.now(),
    )
    assert (
        _eligible_fallback_primary(
            env.conn,
            task_row(env, "t-pool"),
            pol,
            project_id="p1",
            tried={"m1", "m2"},
            now=env.clock.now(),
        )
        is None
    )

    # Once holder stops and m1 is also quota-blocked, ordered fallback is eligible.
    holder_att = dispatched["launched"][0]
    scheduler.stop_attempt(
        env.conn,
        holder_att,
        now=env.clock.now(),
        final_state="stopped",
        runner=env.runner,
    )
    accounts.set_health(
        env.conn,
        "m1",
        "cooldown",
        cooldown_until=env.clock.now() + 3600,
        now=env.clock.now(),
    )
    fb_primary = _eligible_fallback_primary(
        env.conn,
        task_row(env, "t-pool"),
        pol,
        project_id="p1",
        tried={"m1", "m2"},
        now=env.clock.now(),
    )
    assert fb_primary is not None and fb_primary["name"] == "workers"


@pytest.mark.unit
def test_ac_t1_f5_unit_invalid_threat_map_exception_hierarchy():
    assert issubclass(threats.InvalidThreatMap, Conflict)
    for bad_map in (
        None,
        {},
        {"T1": "n/a: ok"},
        {"T1": "n/a: ok", "T2": "n/a: ok", "T9": "n/a: extra"},
        {"T1": "n/a: ok", "T2": "unformatted prose"},
    ):
        with pytest.raises(threats.InvalidThreatMap):
            threats.validate_threat_map(bad_map, ["T1", "T2"])

    with pytest.raises(Conflict) as exc_info:
        threats.parse_threat_ids(["T9"])
    assert not isinstance(exc_info.value, threats.InvalidThreatMap)


# ----------------------------------------------------------- Integration (F4)


@pytest.mark.integration
def test_ac_f1_f4_quota_exhaustion_launches_ordered_fallback_same_tick(
    env, tmp_path
):
    pol = _policy(
        tmp_path,
        extra_worker="""fallback = [
  {mode = "exact", account = "fb-disabled", model = "free-model", est_usd = 0},
  {mode = "exact", account = "fb-ok", model = "free-model", est_usd = 0},
]
""",
    )
    make_account(env, "main", pools=("workers",), grants=[GRANT])
    make_account(env, "fb-disabled", grants=[GRANT])
    make_account(env, "fb-ok", grants=[GRANT])
    accounts.set_enabled(env.conn, "fb-disabled", False, now=env.clock.now())
    make_task(env, "t1", selector=pool("workers"))

    r1 = tick(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=pol
    )
    assert len(r1.dispatched["launched"]) == 1
    att1 = attempt_row(env, r1.dispatched["launched"][0])
    assert att1["account_id"] == "main"

    _finish(
        env, att1, "", log="HTTP 429 rate limit exceeded", exit_code=1
    )
    env.clock.advance(5)
    r2 = tick(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=pol
    )

    assert len(r2.dispatched["launched"]) == 1
    att2 = attempt_row(env, r2.dispatched["launched"][0])
    assert att2["account_id"] == "fb-ok"
    assert att2["task_id"] == "t1"
    assert task_row(env, "t1")["status"] == "in_progress"
    assert task_row(env, "t1")["repair_count"] == 0
    assert json.loads(task_row(env, "t1")["account_selector"])["mode"] == "pool"

    main_health = env.conn.execute(
        "SELECT health FROM accounts WHERE account_id='main'"
    ).fetchone()["health"]
    assert main_health == "cooldown"

    fb_ev = env.conn.execute(
        "SELECT payload FROM events WHERE kind='role.fallback'"
        " AND attempt_id=?",
        (att2["attempt_id"],),
    ).fetchone()
    assert fb_ev is not None
    payload = json.loads(fb_ev["payload"])
    assert payload["chosen"]["account"] == "fb-ok"
    assert payload["quota_evidence"] == {"main": ["health-cooldown"]}

    cli = _run_cli("--data-dir", env.data_dir, "attempt", "show", att2["attempt_id"])
    assert cli.returncode == 0, cli.stderr
    assert json.loads(cli.stdout)["account_id"] == "fb-ok"


@pytest.mark.integration
def test_ac_f1_f4_multi_member_pool_quota_exhaustion_and_secondary_fallback(
    env, tmp_path
):
    pol = _policy(
        tmp_path,
        extra_worker="""fallback = [
  {mode = "exact", account = "fb1", model = "free-model", est_usd = 0},
  {mode = "exact", account = "fb2", model = "free-model", est_usd = 0},
]
""",
    )
    make_account(env, "m1", pools=("workers",), grants=[GRANT])
    make_account(env, "m2", pools=("workers",), grants=[GRANT])
    make_account(env, "fb1", grants=[GRANT])
    make_account(env, "fb2", grants=[GRANT])
    make_task(env, "t1", selector=pool("workers"))

    # Tick 1 -> m1
    r1 = tick(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=pol
    )
    att1 = attempt_row(env, r1.dispatched["launched"][0])
    assert att1["account_id"] == "m1"

    # Tick 2: m1 hits quota -> fails over to primary m2
    _finish(env, att1, "", log="HTTP 429 rate limit exceeded", exit_code=1)
    env.clock.advance(5)
    r2 = tick(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=pol
    )
    att2 = attempt_row(env, r2.dispatched["launched"][0])
    assert att2["account_id"] == "m2"
    sel_mid = json.loads(task_row(env, "t1")["account_selector"])
    assert sel_mid["mode"] == "exact" and sel_mid["id"] == "m2"

    # Tick 3: m2 also hits quota -> primary pool exhausted -> fb1 launches same tick
    _finish(env, att2, "", log="quota exceeded", exit_code=1)
    env.clock.advance(5)
    r3 = tick(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=pol
    )
    assert len(r3.dispatched["launched"]) == 1
    att3 = attempt_row(env, r3.dispatched["launched"][0])
    assert att3["account_id"] == "fb1"
    sel = json.loads(task_row(env, "t1")["account_selector"])
    assert sel["mode"] == "pool" and sel["name"] == "workers"

    fb_payload = json.loads(
        env.conn.execute(
            "SELECT payload FROM events WHERE kind='role.fallback'"
            " AND attempt_id=?",
            (att3["attempt_id"],),
        ).fetchone()["payload"]
    )
    assert fb_payload["quota_evidence"] == {
        "m1": ["health-cooldown"],
        "m2": ["health-cooldown"],
    }

    # Tick 4: fb1 hits quota -> ordered fallback advances to fb2 in same tick
    _finish(env, att3, "", log="429 too many requests", exit_code=1)
    env.clock.advance(5)
    r4 = tick(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=pol
    )
    assert len(r4.dispatched["launched"]) == 1
    att4 = attempt_row(env, r4.dispatched["launched"][0])
    assert att4["account_id"] == "fb2"

    # Tick 5: fb2 fails with non-quota (incorrect_result) -> parks in waiting
    _finish(env, att4, "not json", log="syntax error", exit_code=0)
    env.clock.advance(5)
    r5 = tick(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=pol
    )
    assert r5.dispatched["launched"] == []
    assert task_row(env, "t1")["status"] == "waiting"
    assert task_row(env, "t1")["repair_count"] == 1


@pytest.mark.integration
def test_ac_f1_f4_fallback_respects_spend_and_paid_gates(env, tmp_path):
    pol = _policy(
        tmp_path,
        extra_worker="""fallback = [
  {mode = "exact", account = "paid-fb", model = "paid-model", est_usd = 5},
]
""",
    )
    make_account(env, "main", pools=("workers",), grants=[GRANT])
    make_account(env, "paid-fb", grants=[GRANT])
    make_task(env, "t1", selector=pool("workers"))

    r1 = tick(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=pol
    )
    att1 = attempt_row(env, r1.dispatched["launched"][0])
    _finish(env, att1, "", log="HTTP 429 rate limit exceeded", exit_code=1)

    env.clock.advance(5)
    r2 = tick(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=pol
    )
    assert r2.dispatched["launched"] == []
    assert r2.dispatched["waiting"] == [("t1", "spend-refused")]
    assert env.conn.execute("SELECT COUNT(*) FROM attempts").fetchone()[0] == 1
    assert (
        env.conn.execute(
            "SELECT COUNT(*) FROM events WHERE kind='role.fallback'"
        ).fetchone()[0]
        == 0
    )

    q_cli = _run_cli(
        "--data-dir", env.data_dir, "owner", "questions", "--project", "p1"
    )
    assert q_cli.returncode == 0, q_cli.stderr
    questions = json.loads(q_cli.stdout)
    assert len(questions) == 1
    assert questions[0]["decision_class"] == "spend_over_limit"

    # Raising the project spend limit unblocks the paid fallback on a later tick
    # only when policy cap also permits it (here policy spend_limit_usd = 0
    # still blocks paid spend, enforcing the tighter of the two gates).
    lim_cli = _run_cli(
        "--data-dir",
        env.data_dir,
        "project",
        "set-spend-limit",
        "--project",
        "p1",
        "--usd",
        "10",
    )
    assert lim_cli.returncode == 0, lim_cli.stderr
    r3 = tick(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=pol
    )
    assert r3.dispatched["launched"] == []
    assert r3.dispatched["waiting"] == [("t1", "spend-refused")]

    # When policy spend_limit_usd also authorizes up to $10, the same tick
    # launches the paid fallback cleanly.
    pol_allow = load_policy(
        str(
            (tmp_path / "policy_allow.toml")
            if False
            else _write_policy_file(
                tmp_path / "policy_allow.toml",
                spend_limit=10,
                extra_worker="""fallback = [
  {mode = "exact", account = "paid-fb", model = "paid-model", est_usd = 5},
]
""",
            )
        )
    )
    r4 = tick(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=pol_allow
    )
    assert len(r4.dispatched["launched"]) == 1
    att_paid = attempt_row(env, r4.dispatched["launched"][0])
    assert att_paid["account_id"] == "paid-fb"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='role.fallback' AND attempt_id=?",
        (att_paid["attempt_id"],),
    ).fetchone()[0] == 1


@pytest.mark.integration
def test_ac_f1_f4_capacity_full_and_cap_enforcement_still_wait(env, tmp_path):
    pol = _policy(
        tmp_path,
        extra_worker="""fallback = [
  {mode = "exact", account = "backup", model = "free-model", est_usd = 0},
]
""",
        extra="""
[projects.p1.caps]
workers = 2
""",
    )
    make_account(env, "m1", pools=("workers",), grants=[GRANT], capacity=1)
    make_account(env, "m2", pools=("workers",), grants=[GRANT], capacity=1)
    make_account(env, "backup", grants=[GRANT], capacity=1)

    # Occupy m1 with holder so m1 is capacity-full (non-quota).
    make_task(env, "holder", selector=exact("m1"))
    tick(env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=pol)

    make_task(env, "t1", selector=pool("workers"))
    r1 = tick(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=pol
    )
    att = attempt_row(env, r1.dispatched["launched"][0])
    assert att["account_id"] == "m2"

    # m2 hits quota while m1 is capacity-full -> must wait, never fallback.
    _finish(env, att, "", log="HTTP 429 rate limit exceeded", exit_code=1)
    env.clock.advance(5)
    r2 = tick(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=pol
    )
    assert r2.dispatched["launched"] == []
    assert task_row(env, "t1")["status"] == "waiting"
    assert (
        env.conn.execute(
            "SELECT COUNT(*) FROM events WHERE kind='role.fallback'"
        ).fetchone()[0]
        == 0
    )

    # Verify per-project cap is never bypassed by fallback when workers=1.
    pol_cap1 = _policy(
        tmp_path,
        extra_worker="""fallback = [
  {mode = "exact", account = "backup", model = "free-model", est_usd = 0},
]
""",
        extra="""
[projects.p1.caps]
workers = 1
""",
    )
    make_account(env, "solo", pools=("solo_pool",), grants=[GRANT], capacity=1)
    make_task(env, "t2", selector=pool("solo_pool"))
    # holder still runs on m1 (1 live worker == cap 1), so t2 waits on cap.
    r3 = tick(
        env.conn,
        "p1",
        {"fake": env.runner},
        now=env.clock.now(),
        policy=pol_cap1,
    )
    assert ("t2", "cap-workers") in r3.dispatched["waiting"]
    assert r3.dispatched["launched"] == []


# ----------------------------------------------------------- Integration (F5)


@pytest.mark.integration
def test_ac_t1_f5_invalid_threat_map_consumes_budget_and_exhausts_two_attempt_task(
    env, tmp_path
):
    pol = _policy(tmp_path)
    _, base, seed = make_repo(env.tmp_path)
    make_account(env, "acc-a", pools=("workers",), grants=[GRANT])
    make_account(env, "acc-b", pools=("workers",), grants=[GRANT])
    make_account(env, "acc-c", pools=("workers",), grants=[GRANT])
    make_account(env, "c1", pools=("critics",), grants=[CGRANT])

    make_project(env, "p1")
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id='p1'",
        (json.dumps({"max_attempts": 2}),),
    )
    contracts.add_task(
        env.conn,
        task_id="ta",
        task_revision=1,
        project_id="p1",
        goal_revision="G1",
        milestone_revision="M1",
        outcome_id="O1",
        role="worker",
        backend="fake",
        account_selector=pool("workers"),
        base_sha=base,
        allowed_paths=["src/x.py"],
        risk="A",
        threats=["T1", "T3"],
        now=env.clock.now(),
    )
    contracts.approve_plan(
        env.conn, "p1", milestone_revision="M1", now=env.clock.now()
    )

    # Attempt 1 on acc-a omits threat_map (even with quota-like log noise).
    r1 = tick(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=pol
    )
    att1 = attempt_row(env, r1.dispatched["launched"][0])
    assert att1["account_id"] == "acc-a"
    sha1 = push_candidate(
        seed, att1["attempt_id"], {"src/x.py": "x = 1\n"}, base=base
    )
    _finish(
        env,
        att1,
        json.dumps(_report_for(att1, sha1)),
        log="quoted 429 rate limit in worker stderr",
        exit_code=0,
    )

    env.clock.advance(5)
    r2 = tick(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=pol
    )
    assert r2.submitted == []
    assert r2.critics_queued == []
    assert env.conn.execute("SELECT COUNT(*) FROM submissions").fetchone()[0] == 0
    assert attempt_row(env, att1["attempt_id"])["state"] == "failed"
    assert task_row(env, "ta")["repair_count"] == 1
    assert task_row(env, "ta")["status"] == "in_progress"
    ev1 = _failed_events(env, att1["attempt_id"])[0]
    assert ev1["error_class"] == "incorrect_result"
    assert ev1["counts_against_budget"] is True
    assert ev1["next_account"] == "acc-b"

    # Attempt 2 on acc-b returns a malformed threat_map entry.
    assert len(r2.dispatched["launched"]) == 1
    att2 = attempt_row(env, r2.dispatched["launched"][0])
    assert att2["account_id"] == "acc-b"
    sha2 = push_candidate(
        seed, att2["attempt_id"], {"src/x.py": "x = 2\n"}, base=base
    )
    _finish(
        env,
        att2,
        json.dumps(
            _report_for(
                att2,
                sha2,
                threat_map={
                    "T1": "n/a: ok",
                    "T3": "missing line number and test",
                },
            )
        ),
        log="finished",
        exit_code=0,
    )

    env.clock.advance(5)
    r3 = tick(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=pol
    )
    assert r3.submitted == []
    assert r3.dispatched["launched"] == []
    assert attempt_row(env, att2["attempt_id"])["state"] == "failed"
    assert task_row(env, "ta")["repair_count"] == 2
    assert task_row(env, "ta")["status"] == "deferred"
    ev2 = _failed_events(env, att2["attempt_id"])[0]
    assert ev2["error_class"] == "incorrect_result"
    assert ev2["counts_against_budget"] is True

    # acc-c is never launched and subsequent ticks stay idle.
    assert (
        env.conn.execute(
            "SELECT COUNT(*) FROM attempts WHERE task_id='ta'"
        ).fetchone()[0]
        == 2
    )
    r4 = tick(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=pol
    )
    assert r4.idle


@pytest.mark.integration
def test_ac_t1_f5_stale_fence_and_superseded_revision_never_consume_budget(
    env, tmp_path
):
    pol = _policy(tmp_path)
    _, base, seed = make_repo(env.tmp_path)
    make_account(env, "acc-a", pools=("workers",), grants=[GRANT])
    make_account(env, "acc-b", pools=("workers",), grants=[GRANT])
    make_project(env, "p1")
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id='p1'",
        (json.dumps({"max_attempts": 2}),),
    )

    # Stale fence on live revision still raises FenceError -> abandoned, no budget charge.
    make_task(
        env,
        "t-fence",
        selector=pool("workers"),
        base_sha=base,
        allowed_paths=["src/x.py"],
    )
    env.conn.execute(
        "UPDATE tasks SET risk='A', threats='[\"T1\"]' WHERE task_id='t-fence'"
    )
    r1 = tick(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=pol
    )
    att_f = attempt_row(env, r1.dispatched["launched"][0])
    sha_f = push_candidate(
        seed, att_f["attempt_id"], {"src/x.py": "x = 1\n"}, base=base
    )
    _finish(env, att_f, json.dumps(_report_for(att_f, sha_f)), exit_code=0)
    with tx(env.conn):
        scheduler._bump_task_fence(env.conn, "t-fence", 1, env.clock.now())

    r2 = tick(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=pol
    )
    assert r2.submitted == []
    assert attempt_row(env, att_f["attempt_id"])["state"] == "abandoned"
    assert task_row(env, "t-fence")["repair_count"] == 0
    assert _failed_events(env, att_f["attempt_id"]) == []
    # Superseded-fence re-queued t-fence; stop it so next subcase runs cleanly.
    for row in env.conn.execute(
        "SELECT attempt_id FROM attempts WHERE task_id='t-fence'"
        " AND state='running'"
    ).fetchall():
        scheduler.stop_attempt(env.conn, row["attempt_id"], now=env.clock.now())
    env.conn.execute(
        "UPDATE tasks SET status='deferred' WHERE task_id='t-fence'"
    )

    # Superseded revision also stays FenceError -> abandoned, no budget charge.
    make_task(
        env,
        "t-sup",
        selector=pool("workers"),
        base_sha=base,
        allowed_paths=["src/y.py"],
    )
    env.conn.execute(
        "UPDATE tasks SET risk='A', threats='[\"T1\"]' WHERE task_id='t-sup'"
    )
    r3 = tick(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=pol
    )
    att_s = attempt_row(env, r3.dispatched["launched"][0])
    assert contracts.revise_task(
        env.conn, "t-sup", project_id="p1", now=env.clock.now()
    ) == 2
    sha_s = push_candidate(
        seed, att_s["attempt_id"], {"src/y.py": "y = 1\n"}, base=base
    )
    _finish(env, att_s, json.dumps(_report_for(att_s, sha_s)), exit_code=0)

    r4 = tick(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=pol
    )
    assert attempt_row(env, att_s["attempt_id"])["state"] == "abandoned"
    r1_row = env.conn.execute(
        "SELECT repair_count FROM tasks WHERE task_id='t-sup' AND task_revision=1"
    ).fetchone()
    assert r1_row["repair_count"] == 0


@pytest.mark.integration
def test_ac_t1_f5_cli_autopilot_valid_retry_after_invalid_map_queues_critic(
    env, tmp_path
):
    # Subprocess autopilot uses wall-clock time and <data_dir>/fake-runner.json.
    env.clock.t = time.time()
    cli_runner = FakeRunner(os.path.join(env.data_dir, "fake-runner.json"))
    pol_path = tmp_path / "policy.toml"
    _policy(tmp_path)  # writes policy.toml
    _, base, seed = make_repo(env.tmp_path)
    make_account(env, "acc-a", pools=("workers",), grants=[GRANT])
    make_account(env, "acc-b", pools=("workers",), grants=[GRANT])
    make_account(env, "c1", pools=("critics",), grants=[CGRANT])
    make_project(env, "p1")
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id='p1'",
        (json.dumps({"max_attempts": 2}),),
    )
    make_task(
        env,
        "ta",
        selector=pool("workers"),
        base_sha=base,
        allowed_paths=["src/x.py"],
    )
    env.conn.execute(
        "UPDATE tasks SET risk='A', threats='[\"T1\"]' WHERE task_id='ta'"
    )

    pol = load_policy(str(pol_path))
    r1 = tick(
        env.conn, "p1", {"fake": cli_runner}, now=env.clock.now(), policy=pol
    )
    att1 = attempt_row(env, r1.dispatched["launched"][0])
    sha1 = push_candidate(
        seed, att1["attempt_id"], {"src/x.py": "x = 1\n"}, base=base
    )
    _finish(
        env,
        att1,
        json.dumps(_report_for(att1, sha1)),
        exit_code=0,
        runner=cli_runner,
    )

    env.clock.advance(5)
    r2 = tick(
        env.conn, "p1", {"fake": cli_runner}, now=env.clock.now(), policy=pol
    )
    assert task_row(env, "ta")["repair_count"] == 1
    att2 = attempt_row(env, r2.dispatched["launched"][0])
    assert att2["account_id"] == "acc-b"

    sha2 = push_candidate(
        seed, att2["attempt_id"], {"src/x.py": "x = 2\n"}, base=base
    )
    _finish(
        env,
        att2,
        json.dumps(
            _report_for(
                att2,
                sha2,
                threat_map={
                    "T1": "mitigated: scopepilot/autopilot.py:1079; test: test_ac_t1_f5"
                },
            )
        ),
        exit_code=0,
        runner=cli_runner,
    )

    cli_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "scopepilot.autopilot",
            "--data-dir",
            env.data_dir,
            "--project",
            "p1",
            "--once",
            "--policy",
            str(pol_path),
        ],
        cwd=ROOT,
        env={
            **os.environ,
            "PYTHONPATH": str(ROOT)
            + os.pathsep
            + os.environ.get("PYTHONPATH", ""),
        },
        text=True,
        capture_output=True,
        timeout=20,
    )
    assert cli_proc.returncode == 0, cli_proc.stderr

    assert attempt_row(env, att1["attempt_id"])["state"] == "failed"
    assert attempt_row(env, att2["attempt_id"])["state"] == "completed"
    assert task_row(env, "ta")["status"] == "verified"
    assert task_row(env, f"critic-ta-r1-{att2['attempt_id']}") is not None

    show1 = _run_cli(
        "--data-dir", env.data_dir, "attempt", "show", att1["attempt_id"]
    )
    assert show1.returncode == 0, show1.stderr
    assert json.loads(show1.stdout)["state"] == "failed"
    show2 = _run_cli(
        "--data-dir", env.data_dir, "attempt", "show", att2["attempt_id"]
    )
    assert show2.returncode == 0, show2.stderr
    assert json.loads(show2.stdout)["state"] == "completed"


@pytest.mark.integration
def test_ac_f1_f4_tick_all_quota_fallback_same_tick(env, tmp_path):
    repos_dir = os.path.join(env.data_dir, "repos")
    from scopepilot import gitops

    gitops.init_canonical(repos_dir, "p1")
    pol = _policy(
        tmp_path,
        extra_worker="""fallback = [
  {mode = "exact", account = "backup", model = "free-model", est_usd = 0},
]
""",
    )
    make_account(env, "main", pools=("workers",), grants=[GRANT])
    make_account(env, "backup", grants=[GRANT])
    make_task(env, "t1", selector=pool("workers"))

    r1 = tick_all(
        env.conn, {"fake": env.runner}, now=env.clock.now(), policy=pol
    )
    att1 = attempt_row(env, r1["p1"].dispatched["launched"][0])
    assert att1["account_id"] == "main"

    _finish(env, att1, "", log="429 too many requests", exit_code=1)
    env.clock.advance(5)
    r2 = tick_all(
        env.conn, {"fake": env.runner}, now=env.clock.now(), policy=pol
    )
    assert len(r2["p1"].dispatched["launched"]) == 1
    att2 = attempt_row(env, r2["p1"].dispatched["launched"][0])
    assert att2["account_id"] == "backup"
    assert task_row(env, "t1")["repair_count"] == 0


@pytest.mark.integration
def test_ac_t1_f5_default_full_checklist_invalid_and_schema_non_dict_consume_budget(
    env, tmp_path
):
    pol = _policy(tmp_path)
    _, base, seed = make_repo(env.tmp_path)
    make_account(env, "acc-a", pools=("workers",), grants=[GRANT])
    make_account(env, "acc-b", pools=("workers",), grants=[GRANT])
    make_project(env, "p1")
    env.conn.execute(
        "UPDATE projects SET policy=? WHERE project_id='p1'",
        (json.dumps({"max_attempts": 2}),),
    )
    # Tier A with empty threats defaults to full T1..T8 checklist.
    make_task(
        env,
        "ta-full",
        selector=pool("workers"),
        base_sha=base,
        allowed_paths=["src/x.py"],
    )
    env.conn.execute(
        "UPDATE tasks SET risk='A', threats='[]' WHERE task_id='ta-full'"
    )

    r1 = tick(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=pol
    )
    att1 = attempt_row(env, r1.dispatched["launched"][0])
    sha1 = push_candidate(
        seed, att1["attempt_id"], {"src/x.py": "x = 1\n"}, base=base
    )
    # Missing T2..T8 -> refused by validate_threat_map as InvalidThreatMap.
    _finish(
        env,
        att1,
        json.dumps(
            _report_for(att1, sha1, threat_map={"T1": "n/a: only T1 filled"})
        ),
        exit_code=0,
    )

    env.clock.advance(5)
    r2 = tick(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=pol
    )
    assert task_row(env, "ta-full")["repair_count"] == 1
    assert attempt_row(env, att1["attempt_id"])["exit_code"] == 0
    att2 = attempt_row(env, r2.dispatched["launched"][0])
    assert att2["account_id"] == "acc-b"

    # Attempt 2 returns unknown threat ID T9 -> also refused as incorrect_result -> deferred.
    sha2 = push_candidate(
        seed, att2["attempt_id"], {"src/x.py": "x = 2\n"}, base=base
    )
    full_plus_unknown = {f"T{i}": f"n/a: item {i}" for i in range(1, 9)}
    full_plus_unknown["T9"] = "n/a: unknown"
    _finish(
        env,
        att2,
        json.dumps(_report_for(att2, sha2, threat_map=full_plus_unknown)),
        exit_code=0,
    )

    env.clock.advance(5)
    r3 = tick(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=pol
    )
    assert r3.dispatched["launched"] == []
    assert task_row(env, "ta-full")["repair_count"] == 2
    assert task_row(env, "ta-full")["status"] == "deferred"
    assert _failed_events(env, att2["attempt_id"])[0]["error_class"] == (
        "incorrect_result"
    )
