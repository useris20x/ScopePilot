"""AC-1/F1 regression tests: scheduler.stop_attempt and handoff.handoff
must quarantine an AO attempt and retain BOTH capacity slots while its
`ao spawn` is still in flight (state 'running', external_handle not yet
recorded, dispatch intent pending).

The pre-fix behavior released the account and worker slots and marked
the attempt 'stopped' while `ao spawn` could still create the session —
a freed slot could be handed to another attempt while the AO session
turned out to be real. These tests drive the REAL stop/handoff code
paths, never UPDATE attempts directly:

- unit tests inject the real call at the exact in-flight moment by
  wrapping ao_agent.run_ao (the spawn subprocess boundary);
- integration tests run the real fake-`ao` subprocess (sleeping inside
  `ao spawn`) on one sqlite connection while stop_attempt/handoff
  commits on another — a true cross-connection race.

Boundary guards show the change is scoped: once the session id is
recorded the same calls keep their normal stop+release semantics.

AC-3/M9D additions: a repeated handoff on a resolved (dead) chain tail
is a Conflict, and attach refuses a queued successor whose fence a
second dispatch already replaced — both driven through real paths.
"""
import json
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent))

import helpers
import test_ao_agent as tao
from scopepilot import ao_agent, handoff, scheduler
from scopepilot.db import connect
from scopepilot.errors import Conflict, FenceError


@pytest.fixture
def fake_ao(tmp_path, monkeypatch):
    """The same fake `ao` as test_ao_agent: an argv-recording executable
    on AO_BIN backed by a JSON state file."""
    script = tmp_path / "fake-ao"
    script.write_text(tao.FAKE_AO_SCRIPT)
    script.chmod(0o755)
    state_path = tmp_path / "ao_state.json"
    log = tmp_path / "ao_calls.log"
    state = {
        "log": str(log), "session_id": "sess-abc123",
        "sessions": [],
        "supported": [
            {"id": "claude-code", "label": "Claude Code",
             "authStatus": "authorized"},
            {"id": "codex", "label": "Codex",
             "authStatus": "authorized"},
            {"id": "devin", "label": "Devin",
             "authStatus": "authorized"},
        ],
        "accounts": [dict(a) for a in tao.FAKE_ACCOUNTS],
        "projects": {},
    }
    state_path.write_text(json.dumps(state))
    monkeypatch.setenv("AO_BIN", str(script))
    monkeypatch.setenv("AO_FAKE_STATE", str(state_path))
    return tao.FakeAo(str(script), state_path, log)


def _setup(env, fake_ao, tmp_path):
    """AO project on a real repo + enrolled devin account + an 'ao'
    task + queued attempt att1 (fence 5) — the exact shape spawn_worker
    claims before `ao spawn` runs."""
    _, head, seed = helpers.make_repo(tmp_path)
    tao.add_ao_project(fake_ao, "p1", seed)
    tao.make_account(env, "a1", harness="devin",
                     grants=[("p1", "worker", "ao")])
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    tao.insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                          fence=5)


def _setup_dispatchable(env, fake_ao, tmp_path):
    """_setup but a1 has capacity 2: after the in-flight source is
    quarantined holding one slot, a second dispatch on the
    still-'eligible' task can reserve the other slot — the real path
    that replaces a queued successor's fence (AC-3/F2)."""
    _, head, seed = helpers.make_repo(tmp_path)
    tao.add_ao_project(fake_ao, "p1", seed)
    tao.make_account(env, "a1", harness="devin", capacity=2,
                     grants=[("p1", "worker", "ao")])
    tao.make_ao_task(env, "t1", "a1", base_sha=head)
    tao.insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                          fence=5)


def _worker_slot_held(env, attempt_id):
    return env.conn.execute(
        "SELECT 1 FROM worker_slots WHERE attempt_id=?",
        (attempt_id,)).fetchone() is not None


def _orphaned_session(env):
    row = env.conn.execute(
        "SELECT payload FROM events WHERE kind='ao.session_orphaned'"
    ).fetchone()
    return json.loads(row["payload"])["session_id"] if row else None


def _intercept_spawn(monkeypatch, action):
    """Run `action` at the exact moment `ao spawn` goes in flight — the
    attempt is claimed 'running' with no recorded handle and a pending
    dispatch intent — then let the real spawn subprocess proceed."""
    real_run_ao = ao_agent.run_ao

    def wrapped(args, **kw):
        if args and args[0] == "spawn":
            action()
        return real_run_ao(args, **kw)

    monkeypatch.setattr(ao_agent, "run_ao", wrapped)


# ------------------------------------------------------------- unit

@pytest.mark.unit
def test_stop_attempt_mid_spawn_quarantines_and_holds_slots(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-1/F1: the real scheduler.stop_attempt while `ao spawn` is in
    flight revokes the fence, quarantines and keeps BOTH slots — the
    spawned session may still be created."""
    _setup(env, fake_ao, tmp_path)
    _intercept_spawn(monkeypatch, lambda: scheduler.stop_attempt(
        env.conn, "att1", now=env.clock.now()))

    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert "sess-abc123" in str(ei.value)

    att = helpers.attempt_row(env, "att1")
    assert att["state"] == "quarantined"
    assert att["external_handle"] is None   # never resurrected
    assert helpers.free_account_slots(env, "a1") == 0
    assert _worker_slot_held(env, "att1")
    # submission authority was revoked at stop time
    assert helpers.task_row(env, "t1")["active_fence"] != att["fence"]
    # once the spawn result arrives the live session id is preserved
    # as evidence, not dropped with the slot release
    assert _orphaned_session(env) == "sess-abc123"


@pytest.mark.unit
def test_handoff_mid_spawn_quarantines_source_and_holds_slots(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-1/F1: the real handoff.handoff while `ao spawn` is in flight
    still creates the queued successor under a new fence, but the source
    attempt is quarantined keeping BOTH slots — not stopped+freed."""
    _setup(env, fake_ao, tmp_path)
    handed = {}
    _intercept_spawn(monkeypatch, lambda: handed.setdefault(
        "succ", handoff.handoff(
            env.conn, attempt_id="att1", to_backend="fake",
            reason="operator reroute", now=env.clock.now())))

    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())

    att = helpers.attempt_row(env, "att1")
    assert att["state"] == "quarantined"
    assert helpers.free_account_slots(env, "a1") == 0
    assert _worker_slot_held(env, "att1")
    succ = helpers.attempt_row(env, handed["succ"])
    assert succ["state"] == "queued" and succ["backend"] == "fake"
    task = helpers.task_row(env, "t1")
    assert task["status"] == "eligible"
    assert task["active_fence"] == succ["fence"] != att["fence"]
    assert _orphaned_session(env) == "sess-abc123"


@pytest.mark.unit
def test_stop_then_handoff_mid_spawn_keeps_quarantine_and_slots(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-1/F1 regression: a real stop during the in-flight spawn
    quarantines the source; a real handoff afterwards must NOT release
    the held slots or downgrade the quarantine to 'stopped' — the spawn
    may still complete and create the session."""
    _setup(env, fake_ao, tmp_path)
    handed = {}

    def stop_then_handoff():
        scheduler.stop_attempt(env.conn, "att1", now=env.clock.now())
        handed["succ"] = handoff.handoff(
            env.conn, attempt_id="att1", to_backend="fake",
            reason="operator reroute", now=env.clock.now())

    _intercept_spawn(monkeypatch, stop_then_handoff)

    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())

    att = helpers.attempt_row(env, "att1")
    assert att["state"] == "quarantined"
    assert att["external_handle"] is None          # never resurrected
    assert helpers.free_account_slots(env, "a1") == 0
    assert _worker_slot_held(env, "att1")
    succ = helpers.attempt_row(env, handed["succ"])
    assert succ["state"] == "queued" and succ["backend"] == "fake"
    task = helpers.task_row(env, "t1")
    assert task["status"] == "eligible"
    assert task["active_fence"] == succ["fence"] != att["fence"]
    assert _orphaned_session(env) == "sess-abc123"


@pytest.mark.unit
def test_repeated_handoff_and_stop_mid_spawn_hold_slots(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-1/F1+A1: repeated handoff on the unresolved source is
    idempotent — both calls return the SAME successor and no second
    fence is minted — while repeated stops keep the quarantine and
    both slots."""
    _setup(env, fake_ao, tmp_path)
    handed = []

    def stop_then_handoffs():
        scheduler.stop_attempt(env.conn, "att1", now=env.clock.now())
        for i in range(2):
            handed.append(handoff.handoff(
                env.conn, attempt_id="att1", to_backend="fake",
                reason=f"reroute {i}", now=env.clock.now()))
        scheduler.stop_attempt(env.conn, "att1", now=env.clock.now())

    _intercept_spawn(monkeypatch, stop_then_handoffs)

    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())

    att = helpers.attempt_row(env, "att1")
    assert att["state"] == "quarantined"
    assert att["external_handle"] is None
    assert helpers.free_account_slots(env, "a1") == 0
    assert _worker_slot_held(env, "att1")
    assert handed[0] == handed[1]            # idempotent, one successor
    succ = helpers.attempt_row(env, handed[0])
    assert succ["state"] == "queued"
    task = helpers.task_row(env, "t1")
    assert task["active_fence"] == succ["fence"]
    assert _orphaned_session(env) == "sess-abc123"


@pytest.mark.unit
def test_repeated_handoff_never_fences_attached_successor(
        env, fake_ao, tmp_path, monkeypatch):
    """A1 regression: hand off the in-flight source, attach the
    successor so it is LIVE and running, then hand off the source
    again — the repeat must return the same successor idempotently:
    no new fence (the running successor keeps submission authority),
    no task status reset, and a late stop on the source must not
    fence it either."""
    _setup(env, fake_ao, tmp_path)
    tao.make_account(env, "a2", grants=[("p1", "worker", "fake")])
    handed = {}
    _intercept_spawn(monkeypatch, lambda: handed.setdefault(
        "succ", handoff.handoff(
            env.conn, attempt_id="att1", to_backend="fake",
            reason="operator reroute", now=env.clock.now())))

    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())

    succ_id = handed["succ"]
    handoff.attach(env.conn, attempt_id=succ_id,
                   external_session="fake-sess-1",
                   account_id="a2", now=env.clock.now())
    succ = helpers.attempt_row(env, succ_id)
    assert succ["state"] == "running"

    again = handoff.handoff(env.conn, attempt_id="att1",
                            to_backend="fake", reason="repeat",
                            now=env.clock.now())
    assert again == succ_id                  # no second successor
    task = helpers.task_row(env, "t1")
    assert task["active_fence"] == succ["fence"]   # still authorized
    assert task["status"] == "in_progress"          # not reset

    # a late stop on the quarantined source must not fence the live
    # successor or reset the task it owns
    scheduler.stop_attempt(env.conn, "att1", now=env.clock.now())
    att = helpers.attempt_row(env, "att1")
    assert att["state"] == "quarantined"
    assert helpers.free_account_slots(env, "a1") == 0
    assert _worker_slot_held(env, "att1")
    task = helpers.task_row(env, "t1")
    assert task["active_fence"] == succ["fence"]
    assert task["status"] == "in_progress"
    assert helpers.attempt_row(env, succ_id)["state"] == "running"


@pytest.mark.unit
def test_chain_repeat(env, fake_ao, tmp_path, monkeypatch):
    """D-38 F1 regression (architect/M9C-F1-repro.py): hand off the
    in-flight source, hand off its attached successor again, then
    repeat the handoff on the ORIGINAL source. The repeat must follow
    the successor chain to the live tail — never mint a new fence or
    reset the task status the tail owns (the pre-fix code minted one:
    active_fence 8 != 7)."""
    _setup(env, fake_ao, tmp_path)
    tao.make_account(env, "a2", grants=[("p1", "worker", "fake")])
    handed = {}
    _intercept_spawn(monkeypatch, lambda: handed.setdefault(
        "one", handoff.handoff(
            env.conn, attempt_id="att1", to_backend="fake",
            reason="first", now=env.clock.now())))
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    handoff.attach(env.conn, attempt_id=handed["one"],
                   external_session="session1", account_id="a2",
                   now=env.clock.now())
    two = handoff.handoff(env.conn, attempt_id=handed["one"],
                          to_backend="fake", reason="second",
                          now=env.clock.now())
    handoff.attach(env.conn, attempt_id=two,
                   external_session="session2", account_id="a2",
                   now=env.clock.now())
    before = helpers.task_row(env, "t1")
    again = handoff.handoff(env.conn, attempt_id="att1",
                            to_backend="fake", reason="repeat first",
                            now=env.clock.now())
    after = helpers.task_row(env, "t1")
    assert again == two                          # live chain tail
    assert after["active_fence"] == before["active_fence"]
    assert after["status"] == before["status"]


@pytest.mark.unit
def test_repeated_handoff_dead_tail_conflict(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-3/F3 regression: when the handoff chain's tail resolved dead
    the chain already ended — a repeat handoff on the original source
    is a Conflict and must never mint a new fence. The tail is killed
    through the real stop_attempt path, not a state edit."""
    _setup(env, fake_ao, tmp_path)
    handed = {}
    _intercept_spawn(monkeypatch, lambda: handed.setdefault(
        "succ", handoff.handoff(
            env.conn, attempt_id="att1", to_backend="fake",
            reason="first", now=env.clock.now())))
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())

    # real stop on the still-queued successor: bumps its fence and
    # leaves the chain tail dead
    scheduler.stop_attempt(env.conn, handed["succ"],
                           now=env.clock.now())
    assert helpers.attempt_row(env, handed["succ"])["state"] == "stopped"
    before = helpers.task_row(env, "t1")

    with pytest.raises(Conflict, match="tail"):
        handoff.handoff(env.conn, attempt_id="att1",
                        to_backend="fake", reason="repeat",
                        now=env.clock.now())
    after = helpers.task_row(env, "t1")
    assert after["active_fence"] == before["active_fence"]  # no new fence
    # the unresolved source keeps its quarantine and both slots
    att = helpers.attempt_row(env, "att1")
    assert att["state"] == "quarantined"
    assert helpers.free_account_slots(env, "a1") == 0
    assert _worker_slot_held(env, "att1")


@pytest.mark.unit
def test_attach_refuses_successor_after_redispatch_replaced_fence(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-3/F2 regression: handoff queues a successor and returns the
    task to 'eligible'; a real second dispatch then reserves a fresh
    attempt and replaces the task fence. attach must refuse the
    still-queued successor — its fence no longer matches
    tasks.active_fence, so it can never gain submission authority and
    no session or slots may be bound to it."""
    _setup_dispatchable(env, fake_ao, tmp_path)
    tao.make_account(env, "a2", grants=[("p1", "worker", "fake")])
    handed = {}
    _intercept_spawn(monkeypatch, lambda: handed.setdefault(
        "succ", handoff.handoff(
            env.conn, attempt_id="att1", to_backend="fake",
            reason="reroute", now=env.clock.now())))
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    succ_id = handed["succ"]

    # real second dispatch on the 'eligible' task replaces the fence
    launched = scheduler.dispatch_pass(
        env.conn, "p1", {"ao": env.runner}, now=env.clock.now())
    assert len(launched["launched"]) == 1, launched
    att2 = helpers.attempt_row(env, launched["launched"][0])
    task = helpers.task_row(env, "t1")
    assert task["active_fence"] == att2["fence"]
    assert task["active_fence"] != helpers.attempt_row(
        env, succ_id)["fence"]

    with pytest.raises(FenceError, match="stale fence"):
        handoff.attach(env.conn, attempt_id=succ_id,
                       external_session="fake-sess", account_id="a2",
                       now=env.clock.now())
    succ = helpers.attempt_row(env, succ_id)
    assert succ["state"] == "queued"          # refused, nothing claimed
    assert succ["account_id"] is None
    assert helpers.free_account_slots(env, "a2") == 1


@pytest.mark.unit
def test_stop_after_spawn_recorded_still_releases(
        env, fake_ao, tmp_path):
    """Boundary: once the session id is recorded the spawn is no longer
    in flight — stop keeps its normal stop+release semantics."""
    _setup(env, fake_ao, tmp_path)
    ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert helpers.attempt_row(env, "att1")["external_handle"] \
        == "sess-abc123"

    scheduler.stop_attempt(env.conn, "att1", now=env.clock.now())

    att = helpers.attempt_row(env, "att1")
    assert att["state"] == "stopped"
    assert helpers.free_account_slots(env, "a1") == 1
    assert not _worker_slot_held(env, "att1")


@pytest.mark.unit
def test_handoff_after_spawn_recorded_still_releases(
        env, fake_ao, tmp_path):
    """Boundary: handoff on a settled running attempt (handle recorded)
    keeps its stop+release semantics — no spurious quarantine."""
    _setup(env, fake_ao, tmp_path)
    ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())

    succ = handoff.handoff(env.conn, attempt_id="att1", to_backend="fake",
                           reason="r", now=env.clock.now())

    assert helpers.attempt_row(env, "att1")["state"] == "stopped"
    assert helpers.free_account_slots(env, "a1") == 1
    assert helpers.attempt_row(env, succ)["state"] == "queued"


# ------------------------------------------------------- integration

def _spawn_in_thread(env, outcome):
    """spawn_worker on its own sqlite connection — the real AO spawn
    protocol, just driven concurrently."""
    def _run():
        c = connect(env.data_dir)
        try:
            ao_agent.spawn_worker(c, "att1", now=env.clock.now())
            outcome["result"] = "ok"
        except Exception as e:
            outcome["error"] = e
        finally:
            c.close()

    th = threading.Thread(target=_run)
    th.start()
    return th


def _await_spawn_in_flight(fake_ao, th, timeout=15):
    """The fake `ao` logs its argv before sleeping, so a spawn call in
    the log proves the child process exists right now."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if fake_ao.spawn_calls():
            return
        assert th.is_alive(), "spawn_worker exited before spawning"
        time.sleep(0.05)
    raise AssertionError("ao spawn was never invoked")


@pytest.mark.integration
def test_stop_from_second_connection_during_real_spawn(
        env, fake_ao, tmp_path):
    """Integration boundary: a real `ao spawn` subprocess in flight on
    one connection while scheduler.stop_attempt commits on another —
    quarantine + slots held; the session id arriving afterwards is
    preserved, not resurrected."""
    _setup(env, fake_ao, tmp_path)
    tao.set_spawn_mode(fake_ao, "sleep", sleep_seconds=2)
    outcome = {}
    th = _spawn_in_thread(env, outcome)
    _await_spawn_in_flight(fake_ao, th)

    scheduler.stop_attempt(env.conn, "att1", now=env.clock.now())

    th.join(timeout=15)
    assert not th.is_alive()
    assert isinstance(outcome.get("error"), Conflict)
    att = helpers.attempt_row(env, "att1")
    assert att["state"] == "quarantined"
    assert helpers.free_account_slots(env, "a1") == 0
    assert _worker_slot_held(env, "att1")
    assert _orphaned_session(env) == "sess-abc123"


@pytest.mark.integration
def test_handoff_from_second_connection_during_real_spawn(
        env, fake_ao, tmp_path):
    """Integration boundary: same race with the real handoff path —
    the successor is created while the in-flight source is quarantined
    holding both slots."""
    _setup(env, fake_ao, tmp_path)
    tao.set_spawn_mode(fake_ao, "sleep", sleep_seconds=2)
    outcome = {}
    th = _spawn_in_thread(env, outcome)
    _await_spawn_in_flight(fake_ao, th)

    succ = handoff.handoff(env.conn, attempt_id="att1", to_backend="fake",
                           reason="operator reroute", now=env.clock.now())

    th.join(timeout=15)
    assert not th.is_alive()
    assert isinstance(outcome.get("error"), Conflict)
    att = helpers.attempt_row(env, "att1")
    assert att["state"] == "quarantined"
    assert helpers.free_account_slots(env, "a1") == 0
    assert _worker_slot_held(env, "att1")
    s = helpers.attempt_row(env, succ)
    assert s["state"] == "queued"
    assert helpers.task_row(env, "t1")["active_fence"] == s["fence"]
    assert _orphaned_session(env) == "sess-abc123"


@pytest.mark.integration
def test_stop_then_handoff_from_second_connection_during_real_spawn(
        env, fake_ao, tmp_path):
    """Integration boundary: the real stop then the real handoff on a
    second connection while `ao spawn` sleeps on the first — the
    quarantined source keeps both slots and its unresolved state; the
    arriving session id is preserved as orphan evidence."""
    _setup(env, fake_ao, tmp_path)
    tao.set_spawn_mode(fake_ao, "sleep", sleep_seconds=2)
    outcome = {}
    th = _spawn_in_thread(env, outcome)
    _await_spawn_in_flight(fake_ao, th)

    scheduler.stop_attempt(env.conn, "att1", now=env.clock.now())
    succ = handoff.handoff(env.conn, attempt_id="att1", to_backend="fake",
                           reason="operator reroute", now=env.clock.now())

    th.join(timeout=15)
    assert not th.is_alive()
    assert isinstance(outcome.get("error"), Conflict)
    att = helpers.attempt_row(env, "att1")
    assert att["state"] == "quarantined"
    assert att["external_handle"] is None
    assert helpers.free_account_slots(env, "a1") == 0
    assert _worker_slot_held(env, "att1")
    s = helpers.attempt_row(env, succ)
    assert s["state"] == "queued"
    assert helpers.task_row(env, "t1")["active_fence"] == s["fence"]
    assert _orphaned_session(env) == "sess-abc123"


@pytest.mark.unit
def test_dispatch_reserves_operator_delegated_ao_attempt(env, fake_ao, tmp_path):
    """Minimal AO dispatch integration: run/dispatch reserves an AO attempt
    without requiring an in-process runner; reconcile treats that reserved
    pre-spawn state as stable, and the operator spawn-worker completes the
    launch through the normal AO claim/evidence path."""
    _, head, seed = helpers.make_repo(tmp_path)
    tao.add_ao_project(fake_ao, "p1", seed)
    tao._sync_ao_repos(env)
    tao.make_account(env, "a1", harness="devin",
                     grants=[("p1", "worker", "ao")])
    tao.make_ao_task(env, "t1", "a1", base_sha=head)

    out = scheduler.dispatch_pass(env.conn, "p1", {}, now=env.clock.now())
    assert out["launched"] == []
    assert out["waiting"] == [("t1", "ao-spawn-required")]
    att = env.conn.execute(
        "SELECT * FROM attempts WHERE task_id='t1'").fetchone()
    assert att["state"] == "reserved"
    assert att["runner"] == "ao"
    assert att["account_id"] == "a1"

    rep = scheduler.reconcile(env.conn, {}, now=env.clock.now())
    assert att["attempt_id"] not in rep["quarantined"]
    att = helpers.attempt_row(env, att["attempt_id"])
    assert att["state"] == "reserved"

    spawned = ao_agent.spawn_worker(
        env.conn, att["attempt_id"], now=env.clock.now())
    assert spawned["session_id"] == "sess-abc123"
    att = helpers.attempt_row(env, att["attempt_id"])
    assert att["state"] == "running"
    assert att["external_handle"] == "sess-abc123"
