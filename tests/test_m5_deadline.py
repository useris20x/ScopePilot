import copy
import json
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from scopepilot import decisions, scheduler
from scopepilot.autopilot import tick
from scopepilot.db import connect, tx
from helpers import attempt_row, exact, make_account, make_task

GRANT = ("p1", "worker", "fake")


class _UncertainCancelRunner:
    def __init__(self, runner):
        self.runner = runner

    def __getattr__(self, name):
        return getattr(self.runner, name)

    def cancel(self, handle):
        raise RuntimeError("termination is unconfirmed")


def _running_attempt(env):
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    return out["launched"][0]


def _reserve_attempt(env, task_id, *, project_id="p1"):
    with tx(env.conn):
        task = env.conn.execute(
            "SELECT * FROM tasks WHERE task_id=? AND project_id=?",
            (task_id, project_id)).fetchone()
        scheduler.reserve(env.conn, task, now=env.clock.now())
    return env.conn.execute(
        "SELECT attempt_id FROM attempts WHERE task_id=? AND state='reserved'"
        " ORDER BY created_at DESC LIMIT 1", (task_id,)
    ).fetchone()["attempt_id"]


def _set_deadline(env, attempt_id, *, created, deadline):
    env.conn.execute(
        "UPDATE attempts SET created_at=?, deadline_at=?, updated_at=?"
        " WHERE attempt_id=?",
        (created, deadline, env.clock.now(), attempt_id))
    env.conn.commit()


def _deadline_decisions(env, task_id):
    rows = env.conn.execute(
        "SELECT authority_ref, answer FROM decisions"
        " WHERE authority_ref LIKE ? ORDER BY authority_ref",
        (f"deadline-%:{task_id}%",)).fetchall()
    return [dict(row) for row in rows]


def _deadline_events(env, attempt_id):
    rows = env.conn.execute(
        "SELECT payload FROM events WHERE kind='decision.defaulted'"
        " AND payload LIKE '%\"attempt_id\"%'").fetchall()
    return [json.loads(row["payload"]) for row in rows
            if json.loads(row["payload"]).get("attempt_id") == attempt_id]


def _slot_counts(conn):
    return (
        conn.execute("SELECT COUNT(*) FROM account_slots").fetchone()[0],
        conn.execute("SELECT COUNT(*) FROM worker_slots").fetchone()[0],
    )


@pytest.mark.unit
def test_m5_ac3_extension_is_bounded_by_twice_the_original_duration():
    attempt = {"created_at": "100", "deadline_at": "110"}
    assert decisions._extended_deadline(attempt, 111) == 120
    assert decisions._extended_deadline(attempt, 119) == 120


@pytest.mark.integration
def test_m5_first_overdue_extends_once_from_exact_deadline(env):
    make_account(env, "acc-a", grants=[GRANT])
    make_task(env, "t1", selector=exact("acc-a"))
    att = _running_attempt(env)
    now = env.clock.now()
    _set_deadline(env, att, created=now - 20, deadline=now)

    applied = decisions.apply_due_defaults(env.conn, now=now)
    assert len(applied) == 1
    extended = float(attempt_row(env, att)["deadline_at"])
    assert extended > now
    assert extended == now + 20
    assert decisions.apply_due_defaults(env.conn, now=now) == []

    decisions_for_task = _deadline_decisions(env, "t1")
    assert len(decisions_for_task) == 1
    assert decisions_for_task[0]["answer"] == "extend"
    assert decisions_for_task[0]["authority_ref"] == "deadline-extend:t1"
    assert [event["default"] for event in _deadline_events(env, att)] == [
        "extend",
    ]


@pytest.mark.integration
def test_m5_first_overdue_at_deadline_plus_one_still_extends_once(env):
    make_account(env, "acc-a", grants=[GRANT])
    make_task(env, "t1", selector=exact("acc-a"))
    att = _running_attempt(env)
    now = env.clock.now()
    _set_deadline(env, att, created=now - 20, deadline=now)

    assert len(decisions.apply_due_defaults(env.conn, now=now + 1)) == 1
    assert float(attempt_row(env, att)["deadline_at"]) == now + 20
    assert decisions.apply_due_defaults(env.conn, now=now + 1) == []
    assert [event["default"] for event in _deadline_events(env, att)] == [
        "extend",
    ]


@pytest.mark.integration
def test_m5_second_overdue_after_extension_closes_and_holds_slots(env):
    make_account(env, "acc-a", grants=[GRANT])
    make_task(env, "t1", selector=exact("acc-a"))
    att = _running_attempt(env)
    now = env.clock.now()
    _set_deadline(env, att, created=now - 20, deadline=now)
    assert len(decisions.apply_due_defaults(env.conn, now=now)) == 1
    slots_before = _slot_counts(env.conn)

    env.clock.advance(21)
    after_extension = env.clock.now()
    assert float(attempt_row(env, att)["deadline_at"]) == after_extension - 1
    applied = decisions.apply_due_defaults(env.conn, now=after_extension)
    assert len(applied) == 1
    assert decisions.apply_due_defaults(env.conn, now=after_extension) == []

    attempt = attempt_row(env, att)
    assert attempt["state"] == "quarantined"
    task = env.conn.execute(
        "SELECT status, active_fence FROM tasks WHERE task_id='t1'"
    ).fetchone()
    assert task["status"] == "closed"
    assert task["active_fence"] != attempt["fence"]
    assert _slot_counts(env.conn) == slots_before
    assert _deadline_decisions(env, "t1") == [
        {"authority_ref": f"deadline-close:t1:{att}", "answer": "close"},
        {"authority_ref": "deadline-extend:t1", "answer": "extend"},
    ]
    assert [event["default"] for event in _deadline_events(env, att)] == [
        "extend", "close",
    ]


@pytest.mark.integration
def test_m5_autopilot_deadline_decisions_survive_restart_once(env):
    make_account(env, "acc-a", grants=[GRANT])
    make_task(env, "t1", selector=exact("acc-a"))
    first_tick = tick(env.conn, "p1", {"fake": env.runner},
                      now=env.clock.now())
    att = first_tick.dispatched["launched"][0]
    now = env.clock.now()
    _set_deadline(env, att, created=now - 20, deadline=now)

    overdue = tick(env.conn, "p1", {"fake": env.runner}, now=now)
    assert len(overdue.defaults_applied) == 1
    assert len(_deadline_events(env, att)) == 1
    assert _deadline_events(env, att)[0]["default"] == "extend"

    env.conn.close()
    env.conn = connect(env.data_dir)
    restarted_clock = copy.copy(env.clock)
    restarted_clock.advance(21)
    persisted_runner = type(env.runner)(env.runner.state_path)
    restarted_runner = _UncertainCancelRunner(persisted_runner)

    second_overdue = tick(
        env.conn, "p1", {"fake": restarted_runner},
        now=restarted_clock.now())
    assert len(second_overdue.defaults_applied) == 1
    assert tick(env.conn, "p1", {"fake": restarted_runner},
                now=restarted_clock.now()).defaults_applied == []

    events = _deadline_events(env, att)
    assert [event["default"] for event in events] == ["extend", "close"]
    assert len(_deadline_decisions(env, "t1")) == 2
    assert attempt_row(env, att)["state"] == "quarantined"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM account_slots WHERE attempt_id=?", (att,)
    ).fetchone()[0] == 1
    assert env.conn.execute(
        "SELECT COUNT(*) FROM worker_slots WHERE attempt_id=?", (att,)
    ).fetchone()[0] == 1


@pytest.mark.integration
def test_m5_delayed_first_tick_past_extension_cap_closes_without_false_extend(env):
    make_account(env, "acc-a", grants=[GRANT])
    make_task(env, "t1", selector=exact("acc-a"))
    att = _running_attempt(env)
    now = env.clock.now()
    _set_deadline(env, att, created=now - 20, deadline=now - 10)
    slots_before = _slot_counts(env.conn)

    assert len(decisions.apply_due_defaults(env.conn, now=now)) == 1
    assert attempt_row(env, att)["state"] == "quarantined"
    assert float(attempt_row(env, att)["deadline_at"]) == now - 10
    assert _deadline_decisions(env, "t1") == [
        {"authority_ref": f"deadline-close:t1:{att}", "answer": "close"},
    ]
    assert [event["default"] for event in _deadline_events(env, att)] == [
        "close",
    ]
    assert _slot_counts(env.conn) == slots_before


@pytest.mark.integration
def test_m5_old_revision_cannot_close_a_successor_revision(env):
    make_account(env, "acc-a", grants=[GRANT])
    make_task(env, "t1", selector=exact("acc-a"))
    att = _running_attempt(env)
    now = env.clock.now()
    _set_deadline(env, att, created=now - 20, deadline=now - 1)
    env.conn.execute(
        "UPDATE tasks SET task_revision=task_revision+1, status='in_progress'"
        " WHERE task_id='t1'")
    env.conn.commit()
    task_before = env.conn.execute(
        "SELECT task_revision, active_fence, status FROM tasks"
        " WHERE task_id='t1'").fetchone()
    slots_before = _slot_counts(env.conn)

    assert decisions.apply_due_defaults(env.conn, now=now) == []

    task_after = env.conn.execute(
        "SELECT task_revision, active_fence, status FROM tasks"
        " WHERE task_id='t1'").fetchone()
    assert tuple(task_after) == tuple(task_before)
    assert attempt_row(env, att)["state"] == "running"
    assert _slot_counts(env.conn) == slots_before
    assert _deadline_decisions(env, "t1") == []


@pytest.mark.integration
def test_m5_extension_limit_persists_for_later_attempt_and_revision(env):
    make_account(env, "acc-a", grants=[GRANT])
    make_task(env, "t1", selector=exact("acc-a"))
    first = _running_attempt(env)
    now = env.clock.now()
    _set_deadline(env, first, created=now - 20, deadline=now)
    assert len(decisions.apply_due_defaults(env.conn, now=now)) == 1

    # The fake worker is made absent before the fixture releases its capacity.
    env.runner._save({"handles": {}})
    env.conn.execute(
        "UPDATE attempts SET state='abandoned', updated_at=?"
        " WHERE attempt_id=?", (str(now), first))
    scheduler.release_slots(env.conn, first)
    env.conn.execute(
        "UPDATE tasks SET task_revision=task_revision+1, status='eligible'"
        " WHERE task_id='t1'")
    env.conn.commit()

    second = _running_attempt(env)
    assert (attempt_row(env, second)["task_revision"] !=
            attempt_row(env, first)["task_revision"])
    now = env.clock.now()
    _set_deadline(env, second, created=now - 20, deadline=now - 1)
    assert len(decisions.apply_due_defaults(env.conn, now=now)) == 1
    assert attempt_row(env, second)["state"] == "quarantined"
    refs = {row["authority_ref"]: row["answer"]
            for row in _deadline_decisions(env, "t1")}
    assert refs["deadline-extend:t1"] == "extend"
    assert refs[f"deadline-close:t1:{second}"] == "close"
    assert len([ref for ref in refs if ref.startswith("deadline-extend:")]) == 1
    assert [event["default"] for event in _deadline_events(env, second)] == [
        "close",
    ]


@pytest.mark.integration
def test_m5_concurrent_scans_create_one_extension_decision(env):
    make_account(env, "acc-a", grants=[GRANT])
    make_task(env, "t1", selector=exact("acc-a"))
    att = _running_attempt(env)
    now = env.clock.now()
    _set_deadline(env, att, created=now - 20, deadline=now)
    barrier = Barrier(2)

    def scan():
        conn = connect(env.data_dir)
        try:
            barrier.wait()
            return decisions.apply_due_defaults(conn, now=now)
        finally:
            conn.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: scan(), range(2)))

    assert sum(map(len, results)) == 1
    assert float(attempt_row(env, att)["deadline_at"]) == now + 20
    assert len(_deadline_decisions(env, "t1")) == 1
    assert [event["default"] for event in _deadline_events(env, att)] == [
        "extend",
    ]


@pytest.mark.integration
def test_m5_reserved_extension_reseals_dispatch_packet_before_launch(env):
    make_account(env, "acc-a", grants=[GRANT])
    make_task(env, "t1", selector=exact("acc-a"))
    now = env.clock.now()
    att = _reserve_attempt(env, "t1")
    _set_deadline(env, att, created=now - 20, deadline=now)
    original_digest = attempt_row(env, att)["packet_digest"]

    assert len(decisions.apply_due_defaults(env.conn, now=now)) == 1
    extended = attempt_row(env, att)
    dispatch = env.conn.execute(
        "SELECT packet_digest FROM dispatch_intents WHERE attempt_id=?",
        (att,)).fetchone()
    assert float(extended["deadline_at"]) == now + 20
    assert extended["packet_digest"] != original_digest
    assert dispatch["packet_digest"] == extended["packet_digest"]

    handle = scheduler.launch(
        env.conn, env.runner, attempt_row(env, att), now=now)
    assert handle is not None
    assert attempt_row(env, att)["state"] == "running"


@pytest.mark.integration
def test_m5_ambiguous_launch_tick_enforces_first_and_second_deadline(env):
    make_account(env, "acc-a", grants=[GRANT])
    make_task(env, "t1", selector=exact("acc-a"))
    now = env.clock.now()
    att = _reserve_attempt(env, "t1")
    env.runner.start({"attempt_id": att})
    _set_deadline(env, att, created=now - 20, deadline=now - 1)

    first_tick = tick(env.conn, "p1", {"fake": env.runner}, now=now)
    assert len(first_tick.defaults_applied) == 1
    first_attempt = attempt_row(env, att)
    assert float(first_attempt["deadline_at"]) == now + 18
    assert first_attempt["state"] == "running"
    assert [row["authority_ref"] for row in _deadline_decisions(env, "t1")] == [
        "deadline-extend:t1",
    ]

    env.runner.start({"attempt_id": att})
    _set_deadline(env, att, created=now - 20, deadline=now)
    second_tick = tick(env.conn, "p1", {"fake": env.runner}, now=now)
    assert len(second_tick.defaults_applied) == 1
    assert attempt_row(env, att)["state"] == "quarantined"
    assert [row["authority_ref"] for row in _deadline_decisions(env, "t1")] == [
        f"deadline-close:t1:{att}",
        "deadline-extend:t1",
    ]
    assert [event["default"] for event in _deadline_events(env, att)] == [
        "extend", "close",
    ]


@pytest.mark.integration
def test_m5_project_scoped_deadlines_leave_other_project_untouched(env):
    make_account(env, "acc-a", grants=[GRANT])
    make_task(env, "t1", selector=exact("acc-a"))
    make_account(env, "acc-b", grants=[("p2", "worker", "fake")])
    make_task(env, "t2", project_id="p2", selector=exact("acc-b"))
    now = env.clock.now()
    p1_attempt = _reserve_attempt(env, "t1")
    p2_attempt = _reserve_attempt(env, "t2", project_id="p2")
    env.runner.start({"attempt_id": p2_attempt})
    _set_deadline(env, p1_attempt, created=now - 20, deadline=now)
    _set_deadline(env, p2_attempt, created=now - 20, deadline=now)

    assert len(decisions.apply_due_defaults(
        env.conn, now=now, project_id="p1")) == 1
    assert decisions.apply_due_defaults(
        env.conn, now=now, project_id="p1") == []
    tick(env.conn, "p1", {"fake": env.runner}, now=now)

    assert _deadline_decisions(env, "t1") == [
        {"authority_ref": "deadline-extend:t1", "answer": "extend"},
    ]
    assert _deadline_decisions(env, "t2") == []
    assert float(attempt_row(env, p2_attempt)["deadline_at"]) == now
    assert attempt_row(env, p2_attempt)["state"] == "reserved"
