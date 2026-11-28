import configparser
import io
import json
from pathlib import Path

import pytest

from scopepilot import accounts, alerts, db
from helpers import exact, make_account, make_project, make_task

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True, scope="module")
def _cleanup_module():
    yield
    import gc
    gc.collect()


def test_systemd_user_service_template():
    """AC-2: Verify systemd user unit template at
    scopepilot/templates/scopepilot-autopilot.service."""
    template_path = (
        Path(__file__).parent.parent
        / "scopepilot"
        / "templates"
        / "scopepilot-autopilot.service"
    )
    assert template_path.is_file(), f"Template not found at {template_path}"

    content = template_path.read_text(encoding="utf-8")
    parser = configparser.ConfigParser(interpolation=None)
    parser.read_string(content)

    # [Unit] section
    assert parser.has_section("Unit")
    assert parser.get("Unit", "Description") == "ScopePilot Autopilot Daemon (%i)"
    assert parser.get("Unit", "After") == "default.target"

    # [Service] section
    assert parser.has_section("Service")
    assert parser.get("Service", "Type") == "simple"
    assert (
        parser.get("Service", "ExecStart")
        == "/usr/bin/env python3 -m scopepilot.autopilot --data-dir %h/.scopepilot --project %i"
    )
    assert parser.get("Service", "Restart") == "on-failure"
    assert parser.get("Service", "RestartSec") == "5"
    assert parser.get("Service", "KillSignal") == "SIGTERM"
    assert parser.get("Service", "TimeoutStopSec") == "60"

    # [Install] section
    assert parser.has_section("Install")
    assert parser.get("Install", "WantedBy") == "default.target"


def test_state_snapshot_and_digest_deterministic(env):
    """AC-3: state_snapshot and state_digest produce deterministic canonical hashes."""
    make_project(env, "p1")
    make_account(env, "w1", grants=[("p1", "worker", "fake")])
    make_task(env, "t1", selector=exact("w1"), project_id="p1")

    snap1 = alerts.state_snapshot(env.conn, "p1")
    snap2 = alerts.state_snapshot(env.conn, "p1")
    assert snap1 == snap2

    digest1 = alerts.state_digest(env.conn, "p1")
    digest2 = alerts.state_digest(env.conn, "p1")
    assert digest1 == digest2
    assert len(digest1) == 64  # SHA-256 hex string


def test_initial_alert_and_repeat_suppression(env):
    """AC-3: First call emits exactly one line and records one event.
    Repeated calls emit nothing and record no new events."""
    alerts._LAST_DIGESTS.clear()
    make_project(env, "p1")
    make_account(env, "w1", grants=[("p1", "worker", "fake")])
    make_task(env, "t1", selector=exact("w1"), project_id="p1")

    stream1 = io.StringIO()
    line1 = alerts.emit_if_changed(env.conn, "p1", stream=stream1)
    assert line1 is not None
    assert stream1.getvalue() == line1 + "\n"
    assert "\n" not in line1
    assert line1.startswith("scopepilot alert [p1] digest=")
    assert "tasks=t1:eligible" in line1
    assert "milestones=M1:in_progress" in line1

    # Check event recorded in DB
    events = env.conn.execute(
        "SELECT * FROM events WHERE project_id='p1' AND kind='alert.state_changed'"
    ).fetchall()
    assert len(events) == 1
    ev_payload = json.loads(events[0]["payload"])
    assert ev_payload["line"] == line1
    assert ev_payload["digest"] == alerts.state_digest(env.conn, "p1")
    assert ev_payload["task_summary"] == "t1:eligible"
    assert ev_payload["milestone_summary"] == "M1:in_progress"

    # Repeated calls with no changes
    for _ in range(5):
        stream_repeat = io.StringIO()
        res = alerts.emit_if_changed(env.conn, "p1", stream=stream_repeat)
        assert res is None
        assert stream_repeat.getvalue() == ""

    # Event count must still be 1
    events_after = env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE project_id='p1' AND kind='alert.state_changed'"
    ).fetchone()[0]
    assert events_after == 1


def test_task_status_change_emission(env):
    """AC-3: Modifying task status emits an alert; steady state does not."""
    alerts._LAST_DIGESTS.clear()
    make_project(env, "p1")
    make_account(env, "w1", grants=[("p1", "worker", "fake")])
    make_task(env, "t1", selector=exact("w1"), project_id="p1")

    # Initial emission
    s1 = io.StringIO()
    alerts.emit_if_changed(env.conn, "p1", stream=s1)

    # Change t1 status to in_progress
    with db.tx(env.conn):
        env.conn.execute(
            "UPDATE tasks SET status='in_progress' WHERE task_id='t1' AND project_id='p1'"
        )

    s2 = io.StringIO()
    line2 = alerts.emit_if_changed(env.conn, "p1", stream=s2)
    assert line2 is not None
    assert "tasks=t1:in_progress" in line2

    # Repeat without change -> suppressed
    s3 = io.StringIO()
    assert alerts.emit_if_changed(env.conn, "p1", stream=s3) is None
    assert s3.getvalue() == ""

    # Change t1 status to staged
    with db.tx(env.conn):
        env.conn.execute(
            "UPDATE tasks SET status='staged' WHERE task_id='t1' AND project_id='p1'"
        )

    s4 = io.StringIO()
    line4 = alerts.emit_if_changed(env.conn, "p1", stream=s4)
    assert line4 is not None
    assert "tasks=t1:staged" in line4
    assert "milestones=M1:staged" in line4

    # Verify 3 events total for 3 changes
    events = env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE project_id='p1' AND kind='alert.state_changed'"
    ).fetchone()[0]
    assert events == 3


def test_milestone_state_change_emission(env):
    """AC-3: Milestone verdicts and promotions trigger alert emissions."""
    alerts._LAST_DIGESTS.clear()
    make_project(env, "p1")
    make_account(env, "w1", grants=[("p1", "worker", "fake")])
    make_task(env, "t1", selector=exact("w1"), project_id="p1")

    # Set task to staged
    with db.tx(env.conn):
        env.conn.execute("UPDATE tasks SET status='staged' WHERE task_id='t1'")

    alerts.emit_if_changed(env.conn, "p1", stream=io.StringIO())

    # Add a milestone verdict PASS
    with db.tx(env.conn):
        env.conn.execute(
            "INSERT INTO verdicts (verdict_id, review_job_id, gate, project_id, "
            "subject_revision, criteria_revision, verdict, created_at) "
            "VALUES ('v1', 'r1', 'milestone', 'p1', 'M1', 'M1', 'PASS', ?)",
            (str(env.clock.now()),),
        )

    s_verdict = io.StringIO()
    line_v = alerts.emit_if_changed(env.conn, "p1", stream=s_verdict)
    assert line_v is not None
    assert "milestones=M1:passed" in line_v

    # Repeated check without change -> suppressed
    assert alerts.emit_if_changed(env.conn, "p1", stream=io.StringIO()) is None

    # Apply promotion
    with db.tx(env.conn):
        env.conn.execute(
            "INSERT INTO promotions (intent_id, project_id, milestone_revision, "
            "target_ref, expected_old, new_sha, marker_ref, status, created_at) "
            "VALUES ('p-1', 'p1', 'M1', 'refs/heads/accepted', '0000', '1111', "
            "'refs/marker', 'applied', ?)",
            (str(env.clock.now()),),
        )
        env.conn.execute(
            "UPDATE tasks SET status='delivered' WHERE task_id='t1'"
        )

    s_promo = io.StringIO()
    line_p = alerts.emit_if_changed(env.conn, "p1", stream=s_promo)
    assert line_p is not None
    assert "tasks=t1:delivered" in line_p
    assert "milestones=M1:delivered" in line_p


def test_multi_project_isolation(env):
    """AC-3: Alert state tracking is isolated between distinct projects."""
    alerts._LAST_DIGESTS.clear()
    make_project(env, "p1")
    make_project(env, "p2")
    make_account(env, "w1", grants=[("p1", "worker", "fake"), ("p2", "worker", "fake")])
    make_task(env, "t1", selector=exact("w1"), project_id="p1")
    make_task(env, "t2", selector=exact("w1"), project_id="p2")

    # Initial emissions for both
    l1 = alerts.emit_if_changed(env.conn, "p1", stream=io.StringIO())
    l2 = alerts.emit_if_changed(env.conn, "p2", stream=io.StringIO())
    assert l1 is not None and "alert [p1]" in l1
    assert l2 is not None and "alert [p2]" in l2

    # Change only p1
    with db.tx(env.conn):
        env.conn.execute("UPDATE tasks SET status='in_progress' WHERE task_id='t1'")

    # p1 emits, p2 suppressed
    s1 = io.StringIO()
    s2 = io.StringIO()
    assert alerts.emit_if_changed(env.conn, "p1", stream=s1) is not None
    assert alerts.emit_if_changed(env.conn, "p2", stream=s2) is None
    assert s2.getvalue() == ""


def test_restart_persistence_via_db_events(env):
    """AC-3 & AC-4: State digest survives process restarts by inspecting DB events table."""
    alerts._LAST_DIGESTS.clear()
    make_project(env, "p1")
    make_account(env, "w1", grants=[("p1", "worker", "fake")])
    make_task(env, "t1", selector=exact("w1"), project_id="p1")

    # Emit initial alert
    l1 = alerts.emit_if_changed(env.conn, "p1", stream=io.StringIO())
    assert l1 is not None

    # Simulate process death / restart:
    # 1. Clear in-memory cache
    alerts._LAST_DIGESTS.clear()
    # 2. Open a completely new database connection to data_dir
    fresh_conn = db.connect(env.data_dir)

    # Calling emit_if_changed with fresh connection must NOT emit because DB event persists last digest
    s_fresh = io.StringIO()
    res = alerts.emit_if_changed(fresh_conn, "p1", stream=s_fresh)
    assert res is None
    assert s_fresh.getvalue() == ""

    # Now make a real state change in the DB
    with db.tx(fresh_conn):
        fresh_conn.execute("UPDATE tasks SET status='in_progress' WHERE task_id='t1'")

    # Fresh connection detects the change and emits
    s_fresh_change = io.StringIO()
    res_change = alerts.emit_if_changed(fresh_conn, "p1", stream=s_fresh_change)
    assert res_change is not None
    assert "t1:in_progress" in res_change

    fresh_conn.close()


def test_alert_tracker_and_alias(env):
    """Verify AlertTracker class and check_and_alert alias."""
    make_project(env, "p_trk")
    make_account(env, "w1", grants=[("p_trk", "worker", "fake")])
    make_task(env, "t1", selector=exact("w1"), project_id="p_trk")

    tracker = alerts.AlertTracker()
    s1 = io.StringIO()
    res1 = tracker.emit_if_changed(env.conn, "p_trk", stream=s1)
    assert res1 is not None
    assert tracker.get_last_digest("p_trk") is not None

    # Repeated call via check_and_alert alias
    s2 = io.StringIO()
    res2 = tracker.check_and_alert(env.conn, "p_trk", stream=s2)
    assert res2 is None
    assert s2.getvalue() == ""

    # Module alias check_and_alert
    assert alerts.check_and_alert is alerts.emit_if_changed


def test_empty_project_alerts(env):
    """Verify alert behavior for an empty project with no tasks or milestones."""
    alerts._LAST_DIGESTS.clear()
    make_project(env, "p_empty")

    s1 = io.StringIO()
    line = alerts.emit_if_changed(env.conn, "p_empty", stream=s1)
    assert line is not None
    assert "tasks=none" in line
    assert "milestones=none" in line

    # Repeated call suppressed
    assert alerts.emit_if_changed(env.conn, "p_empty", stream=io.StringIO()) is None
