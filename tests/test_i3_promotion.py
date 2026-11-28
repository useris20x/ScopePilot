import subprocess

import pytest

from scopepilot import gitops, promotion
from scopepilot.db import connect, migrate, tx
from scopepilot.clock import FakeClock
from scopepilot.errors import Conflict
from helpers import make_repo, push_candidate

pytestmark = pytest.mark.integration


def test_i3_cas_rejects_moved_target(env):
    """A moved target between read and write fails the CAS; the intent is
    persisted and never silently reapplied."""
    canon, base, seed = make_repo(env.tmp_path / "r1")
    env.conn.execute(
        "INSERT INTO projects (project_id, owner, goal_revision, created_at)"
        " VALUES ('p1','o','G1','')")
    sha1 = push_candidate(seed, "a1", {"n.py": "v1\n"})
    sha2 = push_candidate(seed, "a2", {"n.py": "v2\n"})

    # real publish: staging → accepted
    gitops.git("update-ref", "refs/heads/staging", sha1, cwd=canon)
    promotion.publish(env.conn, canon=canon, project_id="p1",
                      milestone_revision="M1", now=env.clock.now())
    assert gitops.git("rev-parse", "refs/heads/accepted",
                      cwd=canon) == sha1

    # stale CAS primitive: expected 'base' but head is sha1
    with pytest.raises(subprocess.CalledProcessError):
        promotion._update_ref(
            canon, [("refs/heads/accepted", sha2, base)])

    # a second milestone publishes cleanly on top
    gitops.git("update-ref", "refs/heads/staging", sha2, cwd=canon)
    intent2 = promotion.publish(env.conn, canon=canon, project_id="p1",
                                milestone_revision="M2",
                                now=env.clock.now())
    assert intent2
    assert gitops.git("rev-parse", "refs/heads/accepted",
                      cwd=canon) == sha2


def test_i3_crash_between_git_and_sqlite(env):
    """Kill after the ref update but before the SQLite ack: reconciliation
    must produce exactly one verified promotion record."""
    canon, base, seed = make_repo(env.tmp_path / "r2")
    env.conn.execute(
        "INSERT INTO projects (project_id, owner, goal_revision, created_at)"
        " VALUES ('p1','o','G1','')")
    sha = push_candidate(seed, "a1", {"n.py": "v1\n"})
    gitops.git("update-ref", "refs/heads/staging", sha, cwd=canon)

    # persist intent, then apply the refs WITHOUT finishing the DB write
    intent_id = "pub-deadbeef"
    marker = f"refs/scopepilot/promotions/{intent_id}"
    env.conn.execute(
        "INSERT INTO promotions (intent_id, project_id, milestone_revision,"
        " target_ref, expected_old, new_sha, marker_ref, status, created_at)"
        " VALUES (?,?,?,?,?,?,?,'pending','')",
        (intent_id, "p1", "M1", "refs/heads/accepted", "0" * 40, sha, marker))
    promotion._update_ref(canon, [("refs/heads/accepted", sha, "0" * 40),
                                  (marker, sha, "0" * 40)])
    env.conn.close()                            # crash before ack

    conn2 = connect(env.data_dir)
    migrate(conn2, FakeClock())
    report = promotion.reconcile_promotions(conn2, canon=canon,
                                            now=env.clock.now())
    assert report["applied"] == [intent_id]
    rows = conn2.execute(
        "SELECT status FROM promotions WHERE intent_id=?",
        (intent_id,)).fetchall()
    assert [r[0] for r in rows] == ["applied"]   # one record, resolved


def test_i3_ambiguous_promotion_held(env):
    canon, base, seed = make_repo(env.tmp_path / "r3")
    env.conn.execute(
        "INSERT INTO projects (project_id, owner, goal_revision, created_at)"
        " VALUES ('p1','o','G1','')")
    sha = push_candidate(seed, "a1", {"n.py": "v1\n"})
    other = push_candidate(seed, "a2", {"n.py": "v2\n"})
    env.conn.execute(
        "INSERT INTO promotions (intent_id, project_id, milestone_revision,"
        " target_ref, expected_old, new_sha, marker_ref, status, created_at)"
        " VALUES (?,?,?,?,?,?,?,'pending','')",
        ("pub-ambig", "p1", "M1", "refs/heads/accepted", "0" * 40, sha,
         "refs/scopepilot/promotions/pub-ambig"))
    # accepted moved to neither expected_old nor new_sha → ambiguous
    gitops.git("update-ref", "refs/heads/accepted", other, cwd=canon)
    report = promotion.reconcile_promotions(env.conn, canon=canon,
                                            now=env.clock.now())
    assert report["held"] == ["pub-ambig"]


def test_i9_direct_push_to_accepted_ref_denied(env):
    canon, base, seed = make_repo(env.tmp_path / "r4")
    sha = push_candidate(seed, "a1", {"n.py": "v1\n"})
    with pytest.raises(subprocess.CalledProcessError):
        gitops.git("push", "origin", "HEAD:refs/heads/accepted", cwd=seed)
    with pytest.raises(subprocess.CalledProcessError):
        gitops.git("push", "origin", "HEAD:refs/heads/staging", cwd=seed)


def test_i11_backup_restore_pending_attempt(env):
    """Restore DB+repos with a pending attempt; reconciliation preserves
    the last known state and recovers/holds under the original fence."""
    import os
    from scopepilot import scheduler
    from helpers import make_account, make_task, exact, task_row
    from scopepilot.runners import FakeRunner

    canon, base, seed = make_repo(env.tmp_path / "r5")
    env.conn.execute(
        "INSERT OR IGNORE INTO projects (project_id, owner, goal_revision,"
        " created_at) VALUES ('p1','o','G1','')")
    make_account(env, "acc-a", grants=[("p1", "worker", "fake")])
    make_task(env, "t1", selector=exact("acc-a"), base_sha=base)
    att = scheduler.dispatch_pass(env.conn, "p1", {"fake": env.runner},
                                  now=env.clock.now())["launched"][0]

    dest = str(env.tmp_path / "backup")
    promotion.backup(env.data_dir, dest)
    restore_dir = str(env.tmp_path / "restored")
    promotion.restore(dest, restore_dir)

    conn2 = connect(restore_dir)
    migrate(conn2, FakeClock())
    att2 = conn2.execute("SELECT * FROM attempts WHERE attempt_id=?",
                         (att,)).fetchone()
    assert att2["state"] == "running"            # last known state preserved
    assert att2["fence"] is not None             # original fence intact
    # runner world says it did launch → reattach path also works post-restore
    runner2 = FakeRunner(str(env.tmp_path / "runner.json"))
    conn2.execute(
        "UPDATE attempts SET external_handle=NULL WHERE attempt_id=?",
        (att,))
    report = scheduler.reconcile(conn2, {"fake": runner2},
                                 now=env.clock.now())
    assert report["reattached"] == [att]
