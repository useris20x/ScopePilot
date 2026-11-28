import hashlib
import json
import sys
from typing import Any

from .db import record_event, tx

_LAST_DIGESTS: dict[Any, str] = {}


def derive_milestone_state(
    milestone_rev: str,
    tasks: list[dict[str, Any]],
    promotions: list[dict[str, Any]],
    verdicts: list[dict[str, Any]],
) -> str:
    """Derive the current state string for a milestone based on its
    promotions, verdicts, and tasks."""
    if promotions:
        latest_promo = promotions[-1]
        promo_status = latest_promo.get("status")
        if promo_status == "applied":
            return "delivered"
        if promo_status in ("failed", "held", "unapplied"):
            return promo_status
        if promo_status == "pending":
            return "promoting"

    if tasks:
        statuses = [t.get("status") for t in tasks]
        if all(s == "delivered" for s in statuses):
            return "delivered"
        if all(s == "staged" for s in statuses):
            if verdicts:
                latest_v = verdicts[-1].get("verdict")
                if latest_v == "PASS":
                    return "passed"
                if latest_v == "CHANGES_REQUIRED":
                    return "changes_required"
                if latest_v == "INCONCLUSIVE":
                    return "inconclusive"
            return "staged"
        if any(s == "staged" for s in statuses):
            if all(s in ("staged", "delivered") for s in statuses):
                return "staged"
            return "in_progress"
        if all(s == "proposed" for s in statuses):
            return "proposed"
        if all(s in ("closed", "deferred") for s in statuses):
            return "closed"
        return "in_progress"

    if verdicts:
        latest_v = verdicts[-1].get("verdict")
        if latest_v == "PASS":
            return "passed"
        if latest_v == "CHANGES_REQUIRED":
            return "changes_required"
        if latest_v == "INCONCLUSIVE":
            return "inconclusive"
        return "in_progress"

    return "none"


def state_snapshot(conn, project_id: str) -> dict[str, Any]:
    """Capture canonical state snapshot for tasks and milestones in project_id."""
    task_rows = conn.execute(
        "SELECT task_id, task_revision, milestone_revision, status "
        "FROM tasks WHERE project_id = ? "
        "ORDER BY task_id ASC, task_revision ASC",
        (project_id,),
    ).fetchall()

    promo_rows = conn.execute(
        "SELECT intent_id, milestone_revision, status, new_sha, created_at "
        "FROM promotions WHERE project_id = ? "
        "ORDER BY milestone_revision ASC, created_at ASC, intent_id ASC",
        (project_id,),
    ).fetchall()

    verdict_rows = conn.execute(
        "SELECT verdict_id, subject_revision, verdict, candidate_sha, created_at "
        "FROM verdicts WHERE project_id = ? AND gate = 'milestone' "
        "ORDER BY subject_revision ASC, created_at ASC, verdict_id ASC",
        (project_id,),
    ).fetchall()

    tasks_data = [
        {
            "milestone_revision": r["milestone_revision"],
            "status": r["status"],
            "task_id": r["task_id"],
            "task_revision": r["task_revision"],
        }
        for r in task_rows
    ]

    promotions_data = [
        {
            "intent_id": r["intent_id"],
            "milestone_revision": r["milestone_revision"],
            "new_sha": r["new_sha"],
            "status": r["status"],
        }
        for r in promo_rows
    ]

    verdicts_data = [
        {
            "candidate_sha": r["candidate_sha"],
            "subject_revision": r["subject_revision"],
            "verdict": r["verdict"],
            "verdict_id": r["verdict_id"],
        }
        for r in verdict_rows
    ]

    all_milestone_revs = sorted(
        set(t["milestone_revision"] for t in tasks_data)
        | set(p["milestone_revision"] for p in promotions_data)
        | set(v["subject_revision"] for v in verdicts_data)
    )

    milestones_data = [
        {
            "milestone_revision": m,
            "promotions": [
                p for p in promotions_data if p["milestone_revision"] == m
            ],
            "state": derive_milestone_state(
                m,
                [t for t in tasks_data if t["milestone_revision"] == m],
                [p for p in promotions_data if p["milestone_revision"] == m],
                [v for v in verdicts_data if v["subject_revision"] == m],
            ),
            "verdicts": [
                v for v in verdicts_data if v["subject_revision"] == m
            ],
        }
        for m in all_milestone_revs
    ]

    return {
        "milestones": milestones_data,
        "project_id": project_id,
        "promotions": promotions_data,
        "tasks": tasks_data,
        "verdicts": verdicts_data,
    }


def state_digest(conn, project_id: str) -> str:
    """Compute SHA-256 hex digest of the canonical state snapshot."""
    snapshot = state_snapshot(conn, project_id)
    canonical = json.dumps(snapshot, sort_keys=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def get_last_recorded_digest(conn, project_id: str) -> str | None:
    """Read the latest alert.state_changed digest from SQLite events table."""
    row = conn.execute(
        "SELECT payload FROM events "
        "WHERE project_id = ? AND kind = 'alert.state_changed' "
        "ORDER BY event_id DESC LIMIT 1",
        (project_id,),
    ).fetchone()
    if row is not None:
        try:
            payload = json.loads(row["payload"])
            if isinstance(payload, dict) and "digest" in payload:
                return payload["digest"]
        except Exception:
            pass
    return None


def emit_if_changed(
    conn,
    project_id: str,
    *,
    now: Any = None,
    stream: Any = None,
    state: dict[str, str] | None = None,
    tracker: Any = None,
) -> str | None:
    """Emit change-only alert line to stream/stdout and record an event row
    if project state changed since the last alert."""
    snapshot = state_snapshot(conn, project_id)
    canonical = json.dumps(snapshot, sort_keys=True)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    prev_digest: str | None = None
    if tracker is not None:
        prev_digest = tracker.get_last_digest(project_id)
    elif state is not None:
        prev_digest = state.get(project_id)

    if prev_digest is None:
        prev_digest = get_last_recorded_digest(conn, project_id)

    if prev_digest is None:
        prev_digest = _LAST_DIGESTS.get((id(conn), project_id)) or _LAST_DIGESTS.get(
            project_id
        )

    if prev_digest == digest:
        return None

    tasks_data = snapshot["tasks"]
    if not tasks_data:
        task_summary = "none"
    else:
        latest_task_status: dict[str, str] = {}
        for t in tasks_data:
            latest_task_status[t["task_id"]] = t["status"]
        task_summary = ",".join(
            f"{tid}:{latest_task_status[tid]}"
            for tid in sorted(latest_task_status.keys())
        )

    milestones_data = snapshot["milestones"]
    if not milestones_data:
        milestone_summary = "none"
    else:
        milestone_summary = ",".join(
            f"{m['milestone_revision']}:{m['state']}" for m in milestones_data
        )

    line = (
        f"scopepilot alert [{project_id}] digest={digest[:12]} "
        f"tasks={task_summary} milestones={milestone_summary}"
    )

    out = stream if stream is not None else sys.stdout
    out.write(line + "\n")
    if hasattr(out, "flush"):
        out.flush()

    payload = json.dumps(
        {
            "digest": digest,
            "line": line,
            "tasks": tasks_data,
            "milestones": milestones_data,
            "task_summary": task_summary,
            "milestone_summary": milestone_summary,
        }
    )

    if getattr(conn, "in_transaction", False):
        record_event(
            conn,
            "alert.state_changed",
            "autopilot",
            project_id=project_id,
            payload=payload,
            now=now,
        )
    else:
        with tx(conn):
            record_event(
                conn,
                "alert.state_changed",
                "autopilot",
                project_id=project_id,
                payload=payload,
                now=now,
            )

    _LAST_DIGESTS[(id(conn), project_id)] = digest
    _LAST_DIGESTS[project_id] = digest
    if state is not None:
        state[project_id] = digest
    if tracker is not None:
        tracker.set_last_digest(project_id, digest)

    return line


check_and_alert = emit_if_changed


class AlertTracker:
    """Helper to track state digests explicitly per project."""

    def __init__(self, state: dict[str, str] | None = None):
        self.state: dict[str, str] = dict(state or {})

    def get_last_digest(self, project_id: str) -> str | None:
        return self.state.get(project_id)

    def set_last_digest(self, project_id: str, digest: str) -> None:
        self.state[project_id] = digest

    def emit_if_changed(
        self,
        conn,
        project_id: str,
        *,
        now: Any = None,
        stream: Any = None,
    ) -> str | None:
        return emit_if_changed(
            conn, project_id, now=now, stream=stream, tracker=self
        )

    def check_and_alert(
        self,
        conn,
        project_id: str,
        *,
        now: Any = None,
        stream: Any = None,
    ) -> str | None:
        return self.emit_if_changed(conn, project_id, now=now, stream=stream)
