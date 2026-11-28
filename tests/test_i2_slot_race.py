import threading

import pytest

from scopepilot import scheduler
from scopepilot.db import connect, tx
from scopepilot.runners import FakeRunner
from helpers import (attempt_row, exact, free_account_slots,
                            make_account, make_task, task_row)

pytestmark = pytest.mark.integration

GRANT = ("p1", "worker", "fake")


def test_i2_two_schedulers_one_account_slot(env):
    """Race two reservers for one capacity-1 account: at most one launch."""
    make_account(env, "acc-a", grants=[GRANT], capacity=1)
    make_task(env, "t1", selector=exact("acc-a"))
    make_task(env, "t2", selector=exact("acc-a"))
    barrier = threading.Barrier(2)
    results = []

    def race(task_id):
        c = connect(env.data_dir)
        task = c.execute(
            "SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        barrier.wait()
        try:
            with tx(c):
                att, reason = scheduler.reserve(
                    c, task, now=env.clock.now())
            results.append(att["attempt_id"] if att else reason)
        except Exception as e:
            results.append(str(e))
        finally:
            c.close()

    threads = [threading.Thread(target=race, args=(t,))
               for t in ("t1", "t2")]
    for th in threads:
        th.start()
    for th in threads:
        th.join()

    outcomes = [r for r in results if r and not r.endswith("-full")]
    assert len(outcomes) == 1, f"expected exactly one winner, got {results}"
    assert "capacity-full" in results


def test_i2_crash_before_launch_ack_release(env):
    """Kill coordinator between reserve and start-ack. Runner proves the
    launch never happened → reservation safely released, task eligible."""
    make_account(env, "acc-a", grants=[GRANT])
    make_task(env, "t1", selector=exact("acc-a"))
    with tx(env.conn):
        att, _ = scheduler.reserve(
            env.conn, task_row(env, "t1"), now=env.clock.now())
    env.conn.close()                                # simulated coordinator death
    env.runner._save({"handles": {}})               # runner world: never launched

    conn2 = connect(env.data_dir)
    report = scheduler.reconcile(conn2, {"fake": env.runner},
                                 now=env.clock.now())
    assert report["released"] == [att["attempt_id"]]
    att2 = conn2.execute(
        "SELECT * FROM attempts WHERE attempt_id=?",
        (att["attempt_id"],)).fetchone()
    assert att2["state"] == "abandoned"
    t = conn2.execute("SELECT * FROM tasks WHERE task_id='t1'").fetchone()
    assert t["status"] == "eligible"
    assert conn2.execute(
        "SELECT COUNT(*) FROM account_slots WHERE attempt_id IS NOT NULL"
    ).fetchone()[0] == 0


def test_i2_crash_before_launch_ack_reattach(env):
    """Launch happened but the ack was lost: reconcile reattaches by handle."""
    make_account(env, "acc-a", grants=[GRANT])
    make_task(env, "t1", selector=exact("acc-a"))
    with tx(env.conn):
        att, _ = scheduler.reserve(
            env.conn, task_row(env, "t1"), now=env.clock.now())
    env.runner.start({"attempt_id": att["attempt_id"],
                      "packet_digest": att["packet_digest"]})
    env.conn.close()

    conn2 = connect(env.data_dir)
    report = scheduler.reconcile(conn2, {"fake": env.runner},
                                 now=env.clock.now())
    assert report["reattached"] == [att["attempt_id"]]
    att2 = conn2.execute(
        "SELECT * FROM attempts WHERE attempt_id=?",
        (att["attempt_id"],)).fetchone()
    assert att2["state"] == "running"
    assert att2["external_handle"] == f"fake-{att['attempt_id']}"


def test_i2_ambiguous_launch_quarantines_and_keeps_slot(env):
    """Ambiguous execution → quarantined; its slot stays unavailable while
    unrelated slots remain usable."""
    make_account(env, "acc-a", grants=[GRANT])
    make_account(env, "acc-b", grants=[GRANT])
    make_task(env, "t1", selector=exact("acc-a"))
    make_task(env, "t2", selector=exact("acc-b"))
    with tx(env.conn):
        att, _ = scheduler.reserve(
            env.conn, task_row(env, "t1"), now=env.clock.now())
    # runner state file does not exist → probe 'unknown'
    ghost = FakeRunner(str(env.tmp_path / "no-such-runner.json"))
    report = scheduler.reconcile(
        env.conn, {"fake": ghost}, now=env.clock.now())
    assert report["quarantined"] == [att["attempt_id"]]
    assert free_account_slots(env, "acc-a") == 0    # held while uncertain

    # t2 on a different account is unaffected
    out = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())
    assert len(out["launched"]) == 1
    assert attempt_row(env, out["launched"][0])["account_id"] == "acc-b"
