import json
import os
import sqlite3
import stat
from contextlib import contextmanager

from .errors import ScopePilotError

DB_NAME = "scopepilot.db"

SCHEMA_V1 = """
CREATE TABLE projects (
    project_id TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    goal_revision TEXT NOT NULL,
    outcome TEXT NOT NULL DEFAULT '',
    journey TEXT NOT NULL DEFAULT '',
    accepted_ref TEXT NOT NULL DEFAULT 'refs/heads/accepted',
    staging_ref TEXT NOT NULL DEFAULT 'refs/heads/staging',
    worker_slot_limit INTEGER NOT NULL DEFAULT 2,
    policy TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE accounts (
    account_id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    harness TEXT NOT NULL,
    alias TEXT NOT NULL UNIQUE,
    authorized_owner TEXT NOT NULL,
    credential_ref TEXT,
    assurance TEXT NOT NULL DEFAULT 'none'
        CHECK (assurance IN ('none', 'operator-attested', 'provider-verified')),
    verification_type TEXT,
    verified_at TEXT,
    lifecycle TEXT NOT NULL DEFAULT 'enrolled'
        CHECK (lifecycle IN ('enrolled', 'active', 'draining', 'revoked')),
    health TEXT NOT NULL DEFAULT 'ok'
        CHECK (health IN ('ok', 'cooldown', 'expired')),
    cooldown_until REAL,
    capacity INTEGER NOT NULL DEFAULT 1 CHECK (capacity >= 1),
    created_at TEXT NOT NULL
);

CREATE TABLE pools (
    pool_name TEXT NOT NULL,
    account_id TEXT NOT NULL REFERENCES accounts(account_id),
    PRIMARY KEY (pool_name, account_id)
);

CREATE TABLE account_grants (
    account_id TEXT NOT NULL REFERENCES accounts(account_id),
    project_id TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('pm', 'architect', 'worker', 'critic')),
    backend TEXT NOT NULL CHECK (backend IN ('acpx', 'ao', 'fake')),
    PRIMARY KEY (account_id, project_id, role, backend)
);

CREATE TABLE tasks (
    task_id TEXT NOT NULL,
    task_revision INTEGER NOT NULL,
    project_id TEXT NOT NULL REFERENCES projects(project_id),
    goal_revision TEXT NOT NULL,
    milestone_revision TEXT NOT NULL,
    outcome_id TEXT NOT NULL,
    role TEXT NOT NULL,
    backend TEXT NOT NULL CHECK (backend IN ('acpx', 'ao', 'fake')),
    base_sha TEXT,
    allowed_paths TEXT NOT NULL DEFAULT '[]',
    mandatory_checks TEXT NOT NULL DEFAULT '[]',
    dependencies TEXT NOT NULL DEFAULT '[]',
    account_selector TEXT NOT NULL,
    risk TEXT NOT NULL DEFAULT 'normal',
    status TEXT NOT NULL DEFAULT 'proposed' CHECK (status IN (
        'proposed', 'eligible', 'reserved', 'in_progress', 'waiting',
        'verified', 'approved', 'staged', 'delivered', 'deferred', 'closed')),
    active_fence INTEGER,
    created_at TEXT NOT NULL,
    PRIMARY KEY (task_id, task_revision)
);

CREATE TABLE fences (
    fence INTEGER PRIMARY KEY AUTOINCREMENT,
    attempt_id TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE attempts (
    attempt_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    task_revision INTEGER NOT NULL,
    role TEXT NOT NULL,
    backend TEXT NOT NULL,
    account_id TEXT REFERENCES accounts(account_id),
    state TEXT NOT NULL CHECK (state IN (
        'queued', 'reserved', 'running', 'waiting_decision', 'cancelling',
        'stopped', 'quarantined', 'submitted', 'completed', 'failed', 'abandoned')),
    base_sha TEXT,
    checkpoint_sha TEXT,
    packet_digest TEXT,
    fence INTEGER,
    external_handle TEXT,
    runner TEXT,
    heartbeat_at REAL,
    deadline_at REAL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX idx_attempts_task ON attempts(task_id, task_revision);
CREATE INDEX idx_attempts_state ON attempts(state);

CREATE TABLE account_slots (
    account_id TEXT NOT NULL REFERENCES accounts(account_id),
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    attempt_id TEXT REFERENCES attempts(attempt_id),
    PRIMARY KEY (account_id, ordinal)
);
CREATE UNIQUE INDEX uq_account_slot_attempt
    ON account_slots(attempt_id) WHERE attempt_id IS NOT NULL;

CREATE TABLE worker_slots (
    ordinal INTEGER PRIMARY KEY CHECK (ordinal >= 0),
    attempt_id TEXT REFERENCES attempts(attempt_id)
);
CREATE UNIQUE INDEX uq_worker_slot_attempt
    ON worker_slots(attempt_id) WHERE attempt_id IS NOT NULL;

CREATE TABLE dispatch_intents (
    intent_id TEXT PRIMARY KEY,
    attempt_id TEXT NOT NULL UNIQUE REFERENCES attempts(attempt_id),
    packet_digest TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'launched', 'abandoned')),
    created_at TEXT NOT NULL
);

CREATE TABLE submissions (
    submission_id TEXT PRIMARY KEY,
    idempotency_key TEXT NOT NULL UNIQUE,
    attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id),
    candidate_sha TEXT NOT NULL,
    report_digest TEXT,
    fence INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT,
    attempt_id TEXT,
    kind TEXT NOT NULL,
    actor TEXT NOT NULL,
    payload TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX idx_events_project ON events(project_id);
"""

SCHEMA_V2 = """
ALTER TABLE tasks ADD COLUMN criterion_ids TEXT NOT NULL DEFAULT '[]';
ALTER TABLE tasks ADD COLUMN repair_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tasks ADD COLUMN reviews_used INTEGER NOT NULL DEFAULT 0;

CREATE TABLE check_definitions (
    check_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    project_id TEXT NOT NULL,
    argv TEXT NOT NULL,
    fixture_digest TEXT NOT NULL DEFAULT '',
    env_digest TEXT NOT NULL DEFAULT '',
    timeout_s INTEGER NOT NULL DEFAULT 60,
    expected_exit INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    PRIMARY KEY (check_id, version)
);

CREATE TABLE check_results (
    result_id TEXT PRIMARY KEY,
    check_id TEXT NOT NULL,
    check_version INTEGER NOT NULL,
    sha TEXT NOT NULL,
    env_digest TEXT,
    fixture_digest TEXT,
    exit_status INTEGER,
    log_digest TEXT,
    ran_at TEXT,
    runner TEXT
);
CREATE INDEX idx_check_results_sha ON check_results(sha);

CREATE TABLE verdicts (
    verdict_id TEXT PRIMARY KEY,
    review_job_id TEXT NOT NULL,
    gate TEXT NOT NULL CHECK (gate IN
        ('plan', 'task', 'integration', 'milestone')),
    project_id TEXT NOT NULL,
    subject_revision TEXT NOT NULL,
    criteria_revision TEXT NOT NULL,
    base_sha TEXT,
    candidate_sha TEXT,
    evidence_manifest_digest TEXT,
    verdict TEXT NOT NULL CHECK (verdict IN
        ('PASS', 'CHANGES_REQUIRED', 'INCONCLUSIVE')),
    criterion_evidence TEXT NOT NULL DEFAULT '{}',
    findings TEXT NOT NULL DEFAULT '[]',
    adjudicates TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE decisions (
    question_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    decision_class TEXT NOT NULL CHECK (decision_class IN
        ('implementation', 'technical', 'product', 'owner')),
    authority_ref TEXT,
    owner TEXT NOT NULL,
    options TEXT NOT NULL DEFAULT '[]',
    recommendation TEXT,
    default_action TEXT,
    default_authorized INTEGER NOT NULL DEFAULT 0,
    deadline REAL,
    affected_tasks TEXT NOT NULL DEFAULT '[]',
    condition TEXT,
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'answered', 'defaulted', 'cancelled')),
    answer TEXT,
    answered_by TEXT,
    answered_at REAL,
    created_at TEXT NOT NULL
);
"""

SCHEMA_V3 = """
CREATE TABLE promotions (
    intent_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    milestone_revision TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    expected_old TEXT NOT NULL,
    new_sha TEXT NOT NULL,
    marker_ref TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN
        ('pending', 'applied', 'unapplied', 'held', 'failed')),
    created_at TEXT NOT NULL,
    resolved_at TEXT
);
CREATE UNIQUE INDEX uq_promotion_target
    ON promotions(project_id, milestone_revision, target_ref)
    WHERE status IN ('pending', 'applied');
"""

SCHEMA_V4 = """
ALTER TABLE accounts ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1;
ALTER TABLE accounts ADD COLUMN launcher TEXT;
ALTER TABLE accounts ADD COLUMN limit_5h_seconds INTEGER;
ALTER TABLE accounts ADD COLUMN limit_week_seconds INTEGER;

CREATE TABLE usage_records (
    record_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    attempt_id TEXT,
    project_id TEXT,
    kind TEXT NOT NULL DEFAULT 'wallclock_seconds',
    units REAL NOT NULL DEFAULT 0,
    recorded_at REAL NOT NULL
);
CREATE UNIQUE INDEX uq_usage_attempt ON usage_records(attempt_id)
    WHERE attempt_id IS NOT NULL;
CREATE INDEX idx_usage_account ON usage_records(account_id, recorded_at);

CREATE TABLE account_grants_new (
    account_id TEXT NOT NULL REFERENCES accounts(account_id),
    project_id TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('pm', 'architect', 'worker', 'critic')),
    backend TEXT NOT NULL CHECK (backend IN ('acpx', 'ao', 'fake', 'local')),
    PRIMARY KEY (account_id, project_id, role, backend)
);
INSERT INTO account_grants_new SELECT * FROM account_grants;
DROP TABLE account_grants;
ALTER TABLE account_grants_new RENAME TO account_grants;

CREATE TABLE tasks_new (
    task_id TEXT NOT NULL,
    task_revision INTEGER NOT NULL,
    project_id TEXT NOT NULL REFERENCES projects(project_id),
    goal_revision TEXT NOT NULL,
    milestone_revision TEXT NOT NULL,
    outcome_id TEXT NOT NULL,
    role TEXT NOT NULL,
    backend TEXT NOT NULL CHECK (backend IN ('acpx', 'ao', 'fake', 'local')),
    base_sha TEXT,
    allowed_paths TEXT NOT NULL DEFAULT '[]',
    mandatory_checks TEXT NOT NULL DEFAULT '[]',
    dependencies TEXT NOT NULL DEFAULT '[]',
    account_selector TEXT NOT NULL,
    risk TEXT NOT NULL DEFAULT 'normal',
    status TEXT NOT NULL DEFAULT 'proposed' CHECK (status IN (
        'proposed', 'eligible', 'reserved', 'in_progress', 'waiting',
        'verified', 'approved', 'staged', 'delivered', 'deferred', 'closed')),
    active_fence INTEGER,
    created_at TEXT NOT NULL,
    criterion_ids TEXT NOT NULL DEFAULT '[]',
    repair_count INTEGER NOT NULL DEFAULT 0,
    reviews_used INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (task_id, task_revision)
);
INSERT INTO tasks_new SELECT * FROM tasks;
DROP TABLE tasks;
ALTER TABLE tasks_new RENAME TO tasks;
"""

SCHEMA_V5 = """
ALTER TABLE projects ADD COLUMN sot_path TEXT;
ALTER TABLE projects ADD COLUMN template_digest TEXT;
ALTER TABLE projects ADD COLUMN sot_base_sha TEXT;
"""

SCHEMA_V6 = """
ALTER TABLE projects ADD COLUMN spend_limit_usd REAL NOT NULL DEFAULT 0
    CHECK (spend_limit_usd >= 0);
ALTER TABLE decisions RENAME TO decisions_v5;
CREATE TABLE decisions (
    question_id TEXT PRIMARY KEY, project_id TEXT NOT NULL,
    decision_class TEXT NOT NULL, authority_ref TEXT, owner TEXT NOT NULL,
    options TEXT NOT NULL DEFAULT '[]', recommendation TEXT, default_action TEXT,
    default_authorized INTEGER NOT NULL DEFAULT 0, deadline REAL,
    affected_tasks TEXT NOT NULL DEFAULT '[]', condition TEXT,
    status TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'answered', 'defaulted', 'cancelled')),
    answer TEXT, answered_by TEXT, answered_at REAL, created_at TEXT NOT NULL,
    reason TEXT
);
INSERT INTO decisions SELECT *, NULL FROM decisions_v5;
DROP TABLE decisions_v5;
CREATE TABLE notifications (
    notification_id TEXT PRIMARY KEY, kind TEXT NOT NULL, payload TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending', attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT, created_at TEXT NOT NULL, delivered_at TEXT
);
"""

SCHEMA_V7 = """
ALTER TABLE notifications ADD COLUMN last_attempt_at TEXT;
"""

# D-74: the reports table is the owner-report source of truth. The
# migration creates it once and backfills any pre-table owner.report
# events in the same transaction, so an upgraded database keeps its
# report history and its report_key dedupe state.
SCHEMA_V8 = """
CREATE TABLE reports (
    report_id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id TEXT NOT NULL,
    milestone_revision TEXT NOT NULL,
    report_key TEXT NOT NULL,
    notification_id TEXT NOT NULL,
    text TEXT NOT NULL,
    decision_ids TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    exported_at TEXT
);
CREATE UNIQUE INDEX uq_reports_key
    ON reports(project_id, report_key);
INSERT INTO reports (project_id, milestone_revision, report_key,
                     notification_id, text, decision_ids, created_at)
SELECT project_id,
       COALESCE(json_extract(payload, '$.milestone_revision'), ''),
       COALESCE(json_extract(payload, '$.key'), ''),
       COALESCE(json_extract(payload, '$.notification_id'),
                'report-migrated-' || event_id),
       COALESCE(json_extract(payload, '$.text'), ''),
       COALESCE(json_extract(payload, '$.decision_ids'), '[]'),
       created_at
FROM events
WHERE kind='owner.report' AND json_valid(payload)
ORDER BY event_id
"""

# D-108: explicit owner holds. A hold row is created when a revision
# starts waiting on the owner (hold_id, revision_id, generation,
# created_at, released_at NULL, ended_at NULL); generation is one more
# than the highest previous generation for that revision, and a released
# or ended hold is never reused. Each owner question binds exactly one
# hold_id on its decisions row at creation — immutable — or none
# (dispatch-bound spend questions, unbound legacy rows). released_at is
# set exactly once, by compare-and-set, when every question bound to the
# hold is answered; ended_at marks a hold whose wait episode ended any
# other way — including a status transition the coordinator did not
# perform, which is why the hold-ending rules live in triggers on tasks:
# every 'waiting' exit ends the live holds of that revision no matter
# which code path (or manual update) moved it. Trigger-ended holds record
# wall-clock time; coordinator-ended holds record the logical clock.
# Statements are a list because trigger bodies contain semicolons.
LIVE_BOUND_QUESTIONS = """CREATE VIEW IF NOT EXISTS live_bound_questions AS
    SELECT question_id, hold_id FROM decisions
    WHERE hold_id IS NOT NULL AND answered_at IS NULL AND status != 'cancelled'"""

HOLDS_END_ON_SUPERSESSION = """CREATE TRIGGER IF NOT EXISTS holds_end_on_supersession
    AFTER INSERT ON tasks
    FOR EACH ROW
    BEGIN
        UPDATE holds SET ended_at = (julianday('now') - 2440587.5) * 86400.0
        WHERE project_id = NEW.project_id AND task_id = NEW.task_id
          AND task_revision < NEW.task_revision
          AND released_at IS NULL AND ended_at IS NULL
          AND NOT EXISTS (SELECT 1 FROM live_bound_questions d
                          WHERE d.hold_id = holds.hold_id);
    END"""
HOLDS_END_ON_CANCELLATION = """CREATE TRIGGER IF NOT EXISTS holds_end_on_cancellation
    AFTER UPDATE OF status ON decisions
    WHEN NEW.status = 'cancelled' AND NEW.hold_id IS NOT NULL
    BEGIN
        UPDATE holds SET ended_at = (julianday('now') - 2440587.5) * 86400.0
        WHERE hold_id = NEW.hold_id AND released_at IS NULL AND ended_at IS NULL
          AND EXISTS (SELECT 1 FROM tasks t WHERE t.project_id = holds.project_id
                      AND t.task_id = holds.task_id AND t.task_revision > holds.task_revision)
          AND NOT EXISTS (SELECT 1 FROM live_bound_questions d WHERE d.hold_id = holds.hold_id);
    END"""
SCHEMA_V9 = [
    """CREATE TABLE holds (
        hold_id INTEGER PRIMARY KEY AUTOINCREMENT,
        project_id TEXT NOT NULL,
        task_id TEXT NOT NULL,
        task_revision INTEGER NOT NULL,
        revision_id TEXT NOT NULL,
        generation INTEGER NOT NULL,
        created_at TEXT NOT NULL,
        released_at REAL,
        ended_at REAL
    )""",
    """CREATE INDEX idx_holds_revision
        ON holds(project_id, task_id, task_revision, released_at)""",
    "ALTER TABLE decisions ADD COLUMN hold_id INTEGER",
    LIVE_BOUND_QUESTIONS,
    HOLDS_END_ON_CANCELLATION,
    """CREATE TRIGGER holds_end_on_leave_waiting
    AFTER UPDATE OF status ON tasks
    FOR EACH ROW
    WHEN OLD.status = 'waiting' AND NEW.status <> 'waiting'
    BEGIN
        UPDATE holds SET ended_at = (julianday('now') - 2440587.5) * 86400.0
        WHERE project_id = OLD.project_id
          AND task_id = OLD.task_id
          AND task_revision = OLD.task_revision
          AND released_at IS NULL AND ended_at IS NULL;
    END""",
    """CREATE TRIGGER holds_end_on_drop_waiting
    AFTER DELETE ON tasks
    FOR EACH ROW
    WHEN OLD.status = 'waiting'
    BEGIN
        UPDATE holds SET ended_at = (julianday('now') - 2440587.5) * 86400.0
        WHERE project_id = OLD.project_id
          AND task_id = OLD.task_id
          AND task_revision = OLD.task_revision
          AND released_at IS NULL AND ended_at IS NULL;
    END""",
    HOLDS_END_ON_SUPERSESSION,
    # D-113/D-115: the ONLY legacy adoption path is this migration —
    # exactly one generation-1 hold for each revision already waiting
    # when it runs, in the same transaction.
    """INSERT INTO holds (project_id, task_id, task_revision,
                         revision_id, generation, created_at,
                         released_at, ended_at)
       SELECT project_id, task_id, task_revision,
              task_id || ':' || task_revision, 1,
              (julianday('now') - 2440587.5) * 86400.0, NULL, NULL
       FROM tasks WHERE status = 'waiting'""",

]

MIGRATIONS = {1: SCHEMA_V1, 2: SCHEMA_V2, 3: SCHEMA_V3, 4: SCHEMA_V4,
              5: SCHEMA_V5, 6: SCHEMA_V6, 7: SCHEMA_V7, 8: SCHEMA_V8,
              9: SCHEMA_V9}


def _bind_legacy_holds(conn):
    """D-117: adopt only a single revision proven by one asked event."""
    history = {}
    for project, payload in conn.execute(
            "SELECT project_id, payload FROM events WHERE kind='decision.asked'"):
        try:
            event = json.loads(payload)
        except (ValueError, TypeError):
            continue
        if not isinstance(event, dict) or not isinstance(event.get('question_id'), str):
            continue
        history.setdefault((project, event['question_id']), []).append(event)
    questions = conn.execute(
        "SELECT question_id, project_id FROM decisions WHERE status='open'"
        " AND answered_at IS NULL AND decision_class <> 'spend_over_limit'").fetchall()
    for question_id, project_id in questions:
        events = history.get((project_id, question_id), [])
        if len(events) != 1:
            continue
        held = events[0].get('held_revisions')
        if not isinstance(held, dict):
            continue
        revisions = []
        valid = True
        for task, numbers in held.items():
            if not isinstance(task, str) or not isinstance(numbers, list):
                valid = False
                break
            if any(type(number) is not int for number in numbers):
                valid = False
                break
            revisions.extend((task, number) for number in numbers)
        if not valid or len(revisions) != 1:
            continue
        task, revision = revisions[0]
        conn.execute(
            "UPDATE decisions SET hold_id=(SELECT hold_id FROM holds"
            " WHERE project_id=? AND task_id=? AND task_revision=?"
            " AND generation=1 AND released_at IS NULL AND ended_at IS NULL)"
            " WHERE question_id=? AND project_id=?",
            (project_id, task, revision, question_id, project_id))


SCHEMA_V10 = """
-- D-58: at most one `ao spawn` per AO project in flight. The row is
-- inserted in the same transaction as the reserved->running claim and
-- deleted only when the post-spawn listing resolves (bind or
-- quarantine) or the claim is undone. A crash leaves the row for the
-- operator `ao resolve` path.
CREATE TABLE ao_spawn_lock (
    project_id TEXT PRIMARY KEY,
    attempt_id TEXT NOT NULL,
    claimed_at TEXT NOT NULL
);
"""

SCHEMA_V11 = """
ALTER TABLE ao_spawn_lock ADD COLUMN owner_pid INTEGER;
ALTER TABLE ao_spawn_lock ADD COLUMN owner_start TEXT;
ALTER TABLE ao_spawn_lock ADD COLUMN spawn_pid INTEGER;
ALTER TABLE ao_spawn_lock ADD COLUMN spawn_start TEXT;
ALTER TABLE ao_spawn_lock ADD COLUMN spawn_stale INTEGER NOT NULL DEFAULT 0;
"""

# Historical migrations retain their columns so existing databases upgrade safely.
# These old boot and timestamp fields are no longer used for recovery.
SCHEMA_V12 = """
ALTER TABLE ao_spawn_lock ADD COLUMN owner_pid_ns TEXT;
ALTER TABLE ao_spawn_lock ADD COLUMN spawn_pid_ns TEXT;
ALTER TABLE ao_spawn_lock ADD COLUMN boot_id TEXT;
"""

SCHEMA_V13 = "ALTER TABLE ao_spawn_lock ADD COLUMN created_at TEXT;"
SCHEMA_V14 = "ALTER TABLE ao_spawn_lock ADD COLUMN observed_boot_id TEXT;"

SCHEMA_V15 = """
ALTER TABLE ao_spawn_lock ADD COLUMN flock_path TEXT;
ALTER TABLE ao_spawn_lock ADD COLUMN flock_dev INTEGER;
ALTER TABLE ao_spawn_lock ADD COLUMN flock_ino INTEGER;
"""

SCHEMA_V16 = """
ALTER TABLE tasks ADD COLUMN threats TEXT NOT NULL DEFAULT '[]';
ALTER TABLE submissions ADD COLUMN report_json TEXT;
ALTER TABLE attempts ADD COLUMN ended_at REAL;
ALTER TABLE attempts ADD COLUMN exit_code INTEGER;
ALTER TABLE attempts ADD COLUMN exit_signal TEXT;
ALTER TABLE attempts ADD COLUMN wall_seconds REAL;
ALTER TABLE attempts ADD COLUMN last_output_at REAL;
ALTER TABLE attempts ADD COLUMN log_bytes INTEGER;
ALTER TABLE attempts ADD COLUMN account_selector TEXT;
CREATE TABLE lessons (
    lesson_id INTEGER PRIMARY KEY AUTOINCREMENT,
    text TEXT NOT NULL,
    paths TEXT NOT NULL DEFAULT '[]',
    tags TEXT NOT NULL DEFAULT '[]',
    source TEXT,
    created_at REAL NOT NULL
);
"""

MIGRATIONS = {1: SCHEMA_V1, 2: SCHEMA_V2, 3: SCHEMA_V3, 4: SCHEMA_V4,
              5: SCHEMA_V5, 6: SCHEMA_V6, 7: SCHEMA_V7, 8: SCHEMA_V8,
              9: SCHEMA_V9, 10: SCHEMA_V10, 11: SCHEMA_V11,
              12: SCHEMA_V12, 13: SCHEMA_V13, 14: SCHEMA_V14,
              15: SCHEMA_V15, 16: SCHEMA_V16}


def backup_db(conn: sqlite3.Connection, dest_path: str) -> None:
    out = sqlite3.connect(dest_path)
    conn.backup(out)
    out.close()


def connect(data_dir: str) -> sqlite3.Connection:
    os.makedirs(data_dir, mode=0o700, exist_ok=True)
    os.chmod(data_dir, stat.S_IRWXU)
    conn = sqlite3.connect(os.path.join(data_dir, DB_NAME), isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    return conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (name,)).fetchone() is not None


def migrate(conn: sqlite3.Connection, clock=None) -> list[int]:
    now = str(clock.now()) if clock else ""
    applied = set()
    if _table_exists(conn, "schema_migrations"):
        applied = {r[0] for r in conn.execute(
            "SELECT version FROM schema_migrations")}
    # Pre-merge M9 databases recorded the ao_spawn_lock lineage at
    # versions 6-11, which this combined lineage uses for the M6
    # migrations (the ao lineage now sits at 10-15). Continuing would
    # mark M6 versions applied that never ran, so refuse before any
    # write: ao_spawn_lock present, the M6 v8 reports table absent and
    # nothing recorded beyond v11 is the pre-merge signature.
    if (_table_exists(conn, "ao_spawn_lock")
            and not _table_exists(conn, "reports")
            and max(applied, default=0) <= 11):
        raise ScopePilotError(
            "database was built with the pre-merge M9 schema numbering"
            " (ao_spawn_lock recorded at versions 6-11, no reports"
            " table): refusing to migrate so M6 versions 6-9 are not"
            " misrecorded — rebuild or export the data first")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations"
        " (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
    )
    ran = []
    conn.execute("BEGIN IMMEDIATE")
    try:
        for version in sorted(MIGRATIONS):
            if version in applied:
                continue
            stmts = MIGRATIONS[version]
            if isinstance(stmts, str):
                stmts = stmts.split(";")
            for stmt in stmts:
                if stmt.strip():
                    conn.execute(stmt)
            if version == 9:
                _bind_legacy_holds(conn)
            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                (version, now),
            )
            ran.append(version)
        if 9 in applied or 9 in ran:
            # Also repair databases that applied the original migration 9.
            # This trigger is idempotent and covers future supersession.
            conn.execute(LIVE_BOUND_QUESTIONS)
            conn.execute("DROP TRIGGER IF EXISTS holds_end_on_supersession")
            conn.execute(HOLDS_END_ON_SUPERSESSION)
            conn.execute("DROP TRIGGER IF EXISTS holds_end_on_cancellation")
            conn.execute(HOLDS_END_ON_CANCELLATION)
            # Replace the original v9 triggers as well, including on existing
            # databases created with an SQLite-specific clock expression.
            for name, stmt in (("holds_end_on_leave_waiting", SCHEMA_V9[5]),
                               ("holds_end_on_drop_waiting", SCHEMA_V9[6])):
                conn.execute(f"DROP TRIGGER IF EXISTS {name}")
                conn.execute(stmt)
            # Older zero-bound holds cannot be re-asked: questions bind
            # only the current revision. End without marking as released.
            conn.execute(
                "UPDATE holds SET ended_at=(julianday('now') - 2440587.5) * 86400.0"
                " WHERE released_at IS NULL AND ended_at IS NULL"
                " AND EXISTS (SELECT 1 FROM tasks t"
                " WHERE t.project_id=holds.project_id"
                " AND t.task_id=holds.task_id"
                " AND t.task_revision>holds.task_revision)"
                " AND NOT EXISTS (SELECT 1 FROM live_bound_questions d"
                " WHERE d.hold_id=holds.hold_id)")
        # D-148/F4: the account -> team-run agent mapping is data
        # declared at enrollment — the ONLY link between a ScopePilot
        # account and a team-run agent for the M8A shadow compare (an
        # account_id is never an agent name). Idempotent repair in the
        # style of the v9 triggers above so existing databases gain the
        # enrollment columns without a version bump: teamrun_agent NULL
        # is unmapped, and sandbox path columns default to empty lists.
        # shortcut: unversioned repair keeps the fixed 1..15 lineage tests
        # valid; use a numbered migration when those tests can move.
        if _table_exists(conn, "accounts"):
            cols = {r[1] for r in conn.execute(
                "PRAGMA table_info(accounts)")}
            if "teamrun_agent" not in cols:
                conn.execute(
                    "ALTER TABLE accounts ADD COLUMN teamrun_agent TEXT")
            if "sandbox_ro_paths" not in cols:
                conn.execute(
                    "ALTER TABLE accounts ADD COLUMN sandbox_ro_paths"
                    " TEXT NOT NULL DEFAULT '[]'")
            if "sandbox_rw_paths" not in cols:
                conn.execute(
                    "ALTER TABLE accounts ADD COLUMN sandbox_rw_paths"
                    " TEXT NOT NULL DEFAULT '[]'")
        if _table_exists(conn, "projects"):
            cols = {r[1] for r in conn.execute(
                "PRAGMA table_info(projects)")}
            if "base_sha" not in cols:
                conn.execute(
                    "ALTER TABLE projects ADD COLUMN base_sha TEXT")
        # M28-BIND/D-326 (F1/M7A AC-3/AC-2): persist declared fixture/input
        # paths and fixture repo on check_definitions, plus project ownership,
        # isolation mode, bwrap version, bound input paths/digests, canonical
        # repo, exact execution-time definition digest, and runtime error on
        # check_results so gates can revalidate every result fail-closed.
        # definition_env_digest is required because timeout/execution
        # semantics cannot be recovered from legacy result env_digest without
        # breaking its documented M15 compatibility shape; NULL legacy rows
        # therefore fail closed instead of being interpreted optimistically.
        # Rationale for forward-only unversioned additive column repair:
        # mirrors the D-148/M17 pattern above to keep MIGRATIONS 1..16 and
        # fixed 1..16 lineage assertions in out-of-scope test suites valid
        # while upgrading fresh and pre-M28 databases atomically/idempotently.
        if _table_exists(conn, "check_definitions"):
            cols = {r[1] for r in conn.execute(
                "PRAGMA table_info(check_definitions)")}
            for col, ddl in (
                ("fixture_paths", "TEXT NOT NULL DEFAULT '[]'"),
                ("input_paths", "TEXT NOT NULL DEFAULT '[]'"),
                ("fixture_repo", "TEXT"),
            ):
                if col not in cols:
                    conn.execute(
                        f"ALTER TABLE check_definitions ADD COLUMN {col} {ddl}")
        if _table_exists(conn, "check_results"):
            cols = {r[1] for r in conn.execute(
                "PRAGMA table_info(check_results)")}
            added_project = "project_id" not in cols
            for col, ddl in (
                ("project_id", "TEXT"),
                ("sandbox_mode", "TEXT"),
                ("bwrap_version", "TEXT"),
                ("input_digest", "TEXT NOT NULL DEFAULT ''"),
                ("bound_paths", "TEXT NOT NULL DEFAULT '[]'"),
                ("canonical_repo", "TEXT"),
                ("definition_env_digest", "TEXT"),
                ("error", "TEXT"),
            ):
                if col not in cols:
                    conn.execute(
                        f"ALTER TABLE check_results ADD COLUMN {col} {ddl}")
            if added_project:
                conn.execute(
                    "UPDATE check_results"
                    " SET project_id = ("
                    "     SELECT d.project_id FROM check_definitions d"
                    "     WHERE d.check_id = check_results.check_id"
                    "       AND d.version = check_results.check_version"
                    " )"
                    " WHERE project_id IS NULL")
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    return ran


@contextmanager
def tx(conn: sqlite3.Connection):
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise


def record_event(conn, kind, actor, *, project_id=None, attempt_id=None,
                 payload="{}", now=None):
    conn.execute(
        "INSERT INTO events (project_id, attempt_id, kind, actor, payload, created_at)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        (project_id, attempt_id, kind, actor, payload, str(now or "")),
    )
