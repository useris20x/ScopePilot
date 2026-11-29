import os
import sqlite3
import stat
from contextlib import contextmanager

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

SCHEMA_V7 = """
ALTER TABLE ao_spawn_lock ADD COLUMN owner_pid INTEGER;
ALTER TABLE ao_spawn_lock ADD COLUMN owner_start TEXT;
ALTER TABLE ao_spawn_lock ADD COLUMN spawn_pid INTEGER;
ALTER TABLE ao_spawn_lock ADD COLUMN spawn_start TEXT;
ALTER TABLE ao_spawn_lock ADD COLUMN spawn_stale INTEGER NOT NULL DEFAULT 0;
"""

SCHEMA_V8 = """
-- D-89/D-71: durable evidence for spawn-lock resolution. *_pid_ns is
-- the pid namespace each recorded process identity was observed in
-- (readlink /proc/<pid>/ns/pid): an absent /proc/<pid> proves death
-- only when the resolver's procfs view provably covers that
-- namespace. boot_id is the kernel boot identity ScopePilot recorded
-- against the lock (at claim, or the boot it first observed a
-- pre-tracking row under): a different current boot_id is independent
-- proof every process from the recorded boot is dead.
ALTER TABLE ao_spawn_lock ADD COLUMN owner_pid_ns TEXT;
ALTER TABLE ao_spawn_lock ADD COLUMN spawn_pid_ns TEXT;
ALTER TABLE ao_spawn_lock ADD COLUMN boot_id TEXT;
"""

SCHEMA_V9 = """
-- D-97: the wall-clock creation time ScopePilot's own coordinator
-- wrote when it claimed the lock (str(time.time()) inside
-- _claim_reserved — never the caller-supplied `now` that claimed_at
-- records). It is the ONLY timestamp the reboot inference may
-- compare against the kernel btime: a caller-supplied claimed_at
-- can be backdated or skewed past the margin and never qualifies.
-- Rows predating this column keep NULL — their only recovery
-- evidence is a changed ScopePilot-recorded boot_id, otherwise they
-- stay held as legacy_unknown.
ALTER TABLE ao_spawn_lock ADD COLUMN created_at TEXT;
"""

SCHEMA_V10 = """
-- D-98: observed_boot_id is the kernel boot identity ScopePilot wrote
-- the FIRST time it observed a lock row carrying no boot_id (migrated
-- or legacy rows, and rows claimed while procfs was unreadable).
-- Unlike boot_id — recorded at lock creation, before spawn — it only
-- bounds the observation: the lock becomes releasable solely after a
-- LATER boot_id change. An unreadable current boot_id records nothing
-- and the lock stays held. No wall-clock or /proc/stat btime reboot
-- inference remains (created_at stays for migrated rows, unread).
ALTER TABLE ao_spawn_lock ADD COLUMN observed_boot_id TEXT;
"""

MIGRATIONS = {1: SCHEMA_V1, 2: SCHEMA_V2, 3: SCHEMA_V3, 4: SCHEMA_V4,
              5: SCHEMA_V5, 6: SCHEMA_V6, 7: SCHEMA_V7, 8: SCHEMA_V8,
              9: SCHEMA_V9, 10: SCHEMA_V10}


def _kernel_boot_id():
    """The host kernel boot identity (/proc/sys/kernel/random/boot_id) —
    None when procfs cannot provide it."""
    try:
        with open("/proc/sys/kernel/random/boot_id", encoding="ascii") as f:
            return f.read().strip() or None
    except OSError:
        return None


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


def migrate(conn: sqlite3.Connection, clock=None) -> list[int]:
    now = str(clock.now()) if clock else ""
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations"
        " (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)"
    )
    applied = {r[0] for r in conn.execute("SELECT version FROM schema_migrations")}
    ran = []
    conn.execute("BEGIN IMMEDIATE")
    try:
        for version in sorted(MIGRATIONS):
            if version in applied:
                continue
            for stmt in MIGRATIONS[version].split(";"):
                if stmt.strip():
                    conn.execute(stmt)
            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                (version, now),
            )
            ran.append(version)
        # D-98: rows predating boot tracking (or claimed while procfs
        # was unreadable) get the boot ScopePilot first observed them
        # under recorded as observed_boot_id — only a LATER changed id
        # is reboot evidence for their recovery. boot_id stays the
        # creation-time record and is never back-filled here.
        boot = _kernel_boot_id()
        if boot:
            try:
                conn.execute(
                    "UPDATE ao_spawn_lock SET observed_boot_id=?"
                    " WHERE boot_id IS NULL AND observed_boot_id IS NULL",
                    (boot,))
            except sqlite3.OperationalError:
                pass  # table/column absent on older schemas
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
