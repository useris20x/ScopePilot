import json
import time

import pytest

from scopepilot import decisions, reports, scheduler
from scopepilot import db as dbmod
from scopepilot.db import connect, migrate
from scopepilot.errors import Conflict


@pytest.fixture
def db(tmp_path):
    conn = connect(str(tmp_path))
    migrate(conn)
    conn.execute(
        "INSERT INTO projects (project_id, owner, goal_revision,"
        " created_at) VALUES ('p','o','1','0')")
    yield conn
    conn.close()


def ask(db, cls, **kwargs):
    return decisions.ask(
        db, project_id="p", decision_class=cls, owner="o",
        default_action=kwargs.pop("default_action", "resume"), now=1,
        **kwargs)


def _task_rev(conn, task_id, rev, status, *, project='p', fence=None,
              created='0', role='worker'):
    conn.execute(
        "INSERT INTO tasks (task_id,task_revision,project_id,goal_revision,"
        "milestone_revision,outcome_id,role,backend,account_selector,status,"
        "active_fence,created_at) VALUES (?,?,?,'1','1','x',?,'fake',"
        "'x',?,?,?)", (task_id, rev, project, role, status, fence, created))


def _rev_status(conn, task_id, project='p'):
    return dict(conn.execute(
        "SELECT task_revision,status FROM tasks"
        " WHERE task_id=? AND project_id=?", (task_id, project)))


def _insert_open_decision(conn, qid, *, task='t', created='1',
                          cls='design_flaw'):
    conn.execute(
        "INSERT INTO decisions (question_id,project_id,decision_class,"
        "owner,affected_tasks,status,created_at) VALUES (?,?,?,?,?,'open',?)",
        (qid, 'p', cls, 'o', json.dumps([task]), created))


def _holds(conn, task_id='t', rev=None):
    sql = ("SELECT * FROM holds WHERE task_id=?" +
           (" AND task_revision=?" if rev is not None else "") +
           " ORDER BY generation")
    params = (task_id, rev) if rev is not None else (task_id,)
    return conn.execute(sql, params).fetchall()


def _hold_of(conn, qid):
    return conn.execute(
        "SELECT hold_id FROM decisions WHERE question_id=?",
        (qid,)).fetchone()["hold_id"]


def _asked_event(conn, qid, held):
    dbmod.record_event(conn, 'decision.asked', 'coordinator', project_id='p',
                       payload=json.dumps({'question_id': qid,
                                           'held_revisions': held}), now=1)


# ------------------------------- D-108: schema migration 9

def test_migration_9_creates_hold_schema_on_fresh_db(tmp_path):
    """migrate() runs versions 1-15 on a new database (the hold schema
    lands at v9) and is idempotent: the holds table, its index,
    decisions.hold_id and both wait-exit triggers all exist after one
    run and a second run applies nothing."""
    conn = connect(str(tmp_path))
    try:
        assert migrate(conn) == list(range(1, 17))
        assert migrate(conn) == []
        names = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        assert "holds" in names
        cols = [r[1] for r in conn.execute("PRAGMA table_info(holds)")]
        for col in ("hold_id", "project_id", "task_id", "task_revision",
                    "revision_id", "generation", "created_at",
                    "released_at", "ended_at"):
            assert col in cols
        dcols = [r[1] for r in conn.execute("PRAGMA table_info(decisions)")]
        assert dcols.count("hold_id") == 1
        triggers = {r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='trigger'")}
        assert {"holds_end_on_leave_waiting",
                "holds_end_on_drop_waiting"} <= triggers
        versions = [r[0] for r in conn.execute(
            "SELECT version FROM schema_migrations ORDER BY version")]
        assert versions == list(range(1, 17))
    finally:
        conn.close()


def test_migration_9_upgrades_a_v8_database(tmp_path, monkeypatch):
    """A database created before the D-108 schema migrates from v8
    through the merged target (v9 lands the hold schema): exactly one
    generation-1 live hold is
    created for each revision already waiting (D-113/D-115 — the ONLY
    adoption path), unanswered questions whose event proves the single
    waiting revision bind that hold immutably; already-answered rows stay
    unbound — an unbound
    question never gates and never releases. migrate() stays
    idempotent."""
    conn = connect(str(tmp_path))
    try:
        v8 = {k: v for k, v in dbmod.MIGRATIONS.items() if k <= 8}
        monkeypatch.setattr(dbmod, "MIGRATIONS", v8)
        assert migrate(conn) == [1, 2, 3, 4, 5, 6, 7, 8]
        conn.execute(
            "INSERT INTO projects (project_id, owner, goal_revision,"
            " created_at) VALUES ('p','o','1','0')")
        conn.execute(
            "INSERT INTO decisions (question_id,project_id,"
            "decision_class,owner,affected_tasks,status,created_at)"
            " VALUES ('Q-legacy','p','design_flaw','o','[\"t\"]','open','1')")
        conn.execute(
            "INSERT INTO decisions (question_id,project_id,"
            "decision_class,owner,affected_tasks,status,answer,"
            "answered_by,answered_at,created_at) VALUES ('Q-old','p',"
            "'design_flaw','o','[\"t\"]','answered','ok','o','1','1')")
        conn.execute(
            "INSERT INTO tasks (task_id,task_revision,project_id,"
            "goal_revision,milestone_revision,outcome_id,role,backend,"
            "account_selector,status,created_at) VALUES"
            " ('t',1,'p','1','1','x','worker','fake','x','waiting','0')")
        conn.execute(
            "INSERT INTO tasks (task_id,task_revision,project_id,"
            "goal_revision,milestone_revision,outcome_id,role,backend,"
            "account_selector,status,created_at) VALUES"
            " ('u',1,'p','1','1','x','worker','fake','x','eligible','0')")
        _asked_event(conn, "Q-legacy", {"t": [1]})
        monkeypatch.undo()
        assert migrate(conn) == list(range(9, 17))
        assert migrate(conn) == []
        # the waiting revision got exactly one generation-1 live hold;
        # the non-waiting revision got none
        holds = _holds(conn)
        assert [(h["task_id"], h["task_revision"], h["generation"],
                 h["released_at"], h["ended_at"]) for h in holds] == \
            [('t', 1, 1, None, None)]
        assert holds[0]["revision_id"] == 't:1'
        # D-115: the unanswered-at-migration row bound the new hold;
        # the already-answered row stayed unbound
        assert _hold_of(conn, 'Q-legacy') == holds[0]["hold_id"]
        assert _hold_of(conn, 'Q-old') is None
        # the migrated binding makes the legacy answer count toward
        # release — the hold frees once every bound question answered
        decisions.answer(conn, 'Q-legacy', text='ok', answered_by='o',
                         now=2)
        assert _rev_status(conn, 't') == {1: 'eligible'}
        assert _holds(conn)[0]["released_at"] is not None
        assert conn.execute(
            "SELECT status FROM decisions WHERE question_id='Q-legacy'"
        ).fetchone()["status"] == 'answered'
    finally:
        conn.close()


@pytest.mark.parametrize('role', ['worker', 'critic', 'pm', 'architect'])
def test_migrated_superseded_zero_bound_hold_ends_and_current_releases(
        tmp_path, monkeypatch, role):
    conn = connect(str(tmp_path))
    monkeypatch.setattr(dbmod, 'MIGRATIONS',
                        {k: v for k, v in dbmod.MIGRATIONS.items() if k <= 8})
    migrate(conn)
    conn.execute("INSERT INTO projects (project_id,owner,goal_revision,created_at) VALUES ('p','o','1','0')")
    _task_rev(conn, 't', 1, 'waiting', role=role)
    _task_rev(conn, 't', 2, 'eligible', role=role)
    monkeypatch.undo()
    assert migrate(conn) == list(range(9, 17))
    assert migrate(conn) == []
    old = _holds(conn, rev=1)[0]
    assert old['ended_at'] is not None and old['released_at'] is None
    assert _rev_status(conn, 't') == {1: 'waiting', 2: 'eligible'}
    q = decisions.ask(conn, project_id='p', decision_class='design_flaw',
                      owner='o', affected_tasks=['t'], now=3)
    assert _rev_status(conn, 't') == {1: 'waiting', 2: 'waiting'}
    assert _hold_of(conn, q) == _holds(conn, rev=2)[0]['hold_id']
    decisions.answer(conn, q, text='ok', answered_by='o', now=4)
    assert _rev_status(conn, 't') == {1: 'waiting', 2: 'eligible'}
    assert _holds(conn, rev=1)[0]['released_at'] is None
    assert _holds(conn, rev=2)[0]['released_at'] is not None
    conn.close()


@pytest.mark.parametrize('role', ['critic', 'pm', 'architect'])
def test_migrated_current_zero_bound_hold_reask_for_every_role(
        tmp_path, monkeypatch, role):
    conn = connect(str(tmp_path))
    monkeypatch.setattr(dbmod, 'MIGRATIONS',
                        {k: v for k, v in dbmod.MIGRATIONS.items() if k <= 8})
    migrate(conn)
    conn.execute("INSERT INTO projects (project_id,owner,goal_revision,created_at) VALUES ('p','o','1','0')")
    _task_rev(conn, 't', 1, 'waiting', role=role)
    monkeypatch.undo()
    migrate(conn)
    hold = _live_hold(conn, 't', 1)
    q = decisions.ask(conn, project_id='p', decision_class='design_flaw',
                      owner='o', affected_tasks=['t'], now=2)
    assert _hold_of(conn, q) == hold['hold_id']
    decisions.answer(conn, q, text='ok', answered_by='o', now=3)
    assert _rev_status(conn, 't') == {1: 'eligible'}
    conn.close()


def test_superseding_revision_ends_unbound_hold(db):
    _task_rev(db, 't', 1, 'waiting')
    db.execute("INSERT INTO holds (project_id,task_id,task_revision,revision_id,"
               "generation,created_at) VALUES ('p','t',1,'t:1',1,'0')")
    _task_rev(db, 't', 2, 'eligible')
    old = _holds(db, rev=1)[0]
    assert old['ended_at'] is not None and old['released_at'] is None
    q = ask(db, 'design_flaw', affected_tasks=['t'])
    decisions.answer(db, q, text='ok', answered_by='o', now=2)
    assert _rev_status(db, 't') == {1: 'waiting', 2: 'eligible'}


@pytest.mark.parametrize('case', ['cancel_before', 'cancel_after', 'mixed'])
def test_cancelled_superseded_hold_and_report_agree(db, case):
    _task_rev(db, 't', 1, 'eligible')
    q1 = ask(db, 'design_flaw', affected_tasks=['t'])
    q2 = ask(db, 'design_flaw', affected_tasks=['t']) if case == 'mixed' else None
    if case != 'cancel_after':
        db.execute("UPDATE decisions SET status='cancelled' WHERE question_id=?", (q1,))
    if case == 'cancel_before':
        assert reports._reask_holds(db, 'p') == {'1': ['t-r1']}
    _task_rev(db, 't', 2, 'eligible')
    if case == 'cancel_after':
        assert _holds(db, rev=1)[0]['ended_at'] is None
        db.execute("UPDATE decisions SET status='cancelled' WHERE question_id=?", (q1,))
    if case == 'mixed':
        assert _holds(db, rev=1)[0]['ended_at'] is None
        assert reports._reask_holds(db, 'p') == {}
        decisions.answer(db, q2, text='ok', answered_by='o', now=4)
        old = _holds(db, rev=1)[0]
        assert old['ended_at'] is not None and old['released_at'] is None
        assert reports._reask_holds(db, 'p') == {}
        assert _rev_status(db, 't') == {1: 'waiting', 2: 'eligible'}
        return
    old = _holds(db, rev=1)[0]
    assert old['ended_at'] is not None and old['released_at'] is None
    assert reports._reask_holds(db, 'p') == {}
    assert _rev_status(db, 't') == {1: 'waiting', 2: 'eligible'}


@pytest.mark.parametrize('mixed', [False, True])
def test_cancelled_superseded_v8_hold_is_ended(tmp_path, monkeypatch, mixed):
    conn = connect(str(tmp_path))
    monkeypatch.setattr(dbmod, 'MIGRATIONS',
                        {k: v for k, v in dbmod.MIGRATIONS.items() if k <= 8})
    migrate(conn)
    conn.execute("INSERT INTO projects (project_id,owner,goal_revision,created_at) VALUES ('p','o','1','0')")
    _task_rev(conn, 't', 1, 'waiting')
    _insert_open_decision(conn, 'cancelled')
    _asked_event(conn, 'cancelled', {'t': [1]})
    conn.execute("UPDATE decisions SET status='cancelled' WHERE question_id='cancelled'")
    if mixed:
        _insert_open_decision(conn, 'live')
        _asked_event(conn, 'live', {'t': [1]})
    _task_rev(conn, 't', 2, 'eligible')
    monkeypatch.undo()
    assert migrate(conn) == list(range(9, 17))
    old = _holds(conn, rev=1)[0]
    assert _hold_of(conn, 'cancelled') is None
    assert old['released_at'] is None
    if mixed:
        assert _hold_of(conn, 'live') == old['hold_id']
        assert old['ended_at'] is None
        decisions.answer(conn, 'live', text='ok', answered_by='o', now=4)
    old = _holds(conn, rev=1)[0]
    assert old['ended_at'] is not None and old['released_at'] is None
    assert migrate(conn) == []
    assert reports._reask_holds(conn, 'p') == {}
    assert _rev_status(conn, 't') == {1: 'waiting', 2: 'eligible'}
    assert [r['task_revision'] for r in conn.execute(
        "SELECT task_revision FROM tasks WHERE task_id='t' AND status='eligible'")] == [2]
    conn.execute("UPDATE tasks SET account_selector='{}' WHERE task_id='t'")
    monkeypatch.setattr(scheduler.accounts, 'select_account',
                        lambda *args, **kwargs: ('account', None))
    old_task = conn.execute(
        "SELECT * FROM tasks WHERE task_id='t' AND task_revision=1").fetchone()
    with dbmod.tx(conn), pytest.raises(Conflict, match='task-not-eligible'):
        scheduler.reserve(conn, old_task, now=5)
    reports.transitions(conn, project_id='p', now=5)
    state = json.loads(conn.execute(
        "SELECT payload FROM events WHERE kind='owner.report_state' ORDER BY event_id DESC LIMIT 1"
    ).fetchone()['payload'])
    assert 't-r1' in state['state']['superseded']
    assert not state['state'].get('held_needing_reask')
    conn.close()


def test_mixed_answer_before_supersession_releases_current_hold(db, monkeypatch):
    _task_rev(db, 't', 1, 'eligible')
    cancelled = ask(db, 'design_flaw', affected_tasks=['t'])
    live = ask(db, 'design_flaw', affected_tasks=['t'])
    db.execute("UPDATE decisions SET status='cancelled' WHERE question_id=?", (cancelled,))
    decisions.answer(db, live, text='ok', answered_by='o', now=4)
    old = _holds(db, rev=1)[0]
    assert old['released_at'] == 4 and old['ended_at'] is None
    _task_rev(db, 't', 2, 'eligible')
    # D-118/D-131: the released superseded revision keeps 'eligible'
    # status but is never reservable — the conditional claim fails
    # closed on the current-revision check
    assert _rev_status(db, 't') == {1: 'eligible', 2: 'eligible'}
    db.execute("UPDATE tasks SET account_selector='{}' WHERE task_id='t'")
    monkeypatch.setattr(scheduler.accounts, 'select_account',
                        lambda *args, **kwargs: ('account', None))
    old_task = db.execute(
        "SELECT * FROM tasks WHERE task_id='t' AND task_revision=1"
    ).fetchone()
    with dbmod.tx(db), pytest.raises(Conflict, match='task-not-eligible'):
        scheduler.reserve(db, old_task, now=5)


def test_released_then_superseded_revision_fails_reserve(db, monkeypatch):
    """AC-F2-1/D-118: release -> supersede -> reserve fails closed —
    a revision released before its supersessor arrived stays 'eligible'
    on the row but reserve() refuses it, so it never consumes capacity
    for work the submission fence would reject as superseded."""
    _task_rev(db, 't', 1, 'eligible')
    q = ask(db, 'design_flaw', affected_tasks=['t'])
    decisions.answer(db, q, text='ok', answered_by='o', now=2)
    assert _rev_status(db, 't') == {1: 'eligible'}
    _task_rev(db, 't', 2, 'eligible')
    assert _rev_status(db, 't') == {1: 'eligible', 2: 'eligible'}
    db.execute("UPDATE tasks SET account_selector='{}' WHERE task_id='t'")
    monkeypatch.setattr(scheduler.accounts, 'select_account',
                        lambda *args, **kwargs: ('account', None))
    old_task = db.execute(
        "SELECT * FROM tasks WHERE task_id='t' AND task_revision=1"
    ).fetchone()
    with dbmod.tx(db), pytest.raises(Conflict, match='task-not-eligible'):
        scheduler.reserve(db, old_task, now=5)
    assert _rev_status(db, 't') == {1: 'eligible', 2: 'eligible'}
    assert db.execute(
        "SELECT COUNT(*) FROM attempts WHERE task_id='t'"
    ).fetchone()[0] == 0


def test_dispatch_pass_reserves_only_current_revision(env):
    """AC-F2-2: through the real dispatch pass a released-then-superseded
    revision is never queued or reserved — only the current revision
    receives an attempt."""
    from helpers import make_account, make_task, pool
    make_account(env, 'a1', pools=('workers',),
                 grants=(('p', 'worker', 'fake'),), capacity=1)
    make_task(env, 't', selector=pool('workers'), project_id='p')
    q = decisions.ask(env.conn, project_id='p', decision_class='design_flaw',
                      owner='o', affected_tasks=['t'], now=env.clock.now())
    decisions.answer(env.conn, q, text='ok', answered_by='owner',
                     now=env.clock.now())
    # r1 released-and-eligible; r2 arrives and supersedes it
    env.conn.execute(
        "INSERT INTO tasks (task_id, task_revision, project_id,"
        " goal_revision, milestone_revision, outcome_id, role, backend,"
        " base_sha, allowed_paths, mandatory_checks, dependencies,"
        " criterion_ids, account_selector, status, created_at)"
        " VALUES ('t', 2, 'p', 'G1', 'M1', 'O1', 'worker', 'fake',"
        " NULL, '[]', '[]', '[]', '[]', ?, 'eligible', '0')",
        (json.dumps(pool('workers')),))
    res = scheduler.dispatch_pass_all(
        env.conn, {"fake": env.runner}, now=env.clock.now())
    (att,) = res['p']['launched']
    assert res['p']['waiting'] == []
    assert env.conn.execute(
        "SELECT task_revision FROM attempts WHERE attempt_id=?",
        (att,)).fetchone()[0] == 2
    assert env.conn.execute(
        "SELECT COUNT(*) FROM attempts WHERE task_id='t'"
        " AND task_revision=1").fetchone()[0] == 0


def test_hold_trigger_timestamp_uses_epoch_seconds(db):
    _task_rev(db, 't', 1, 'eligible')
    ask(db, 'design_flaw', affected_tasks=['t'])
    before = time.time()
    db.execute("UPDATE tasks SET status='closed' WHERE task_id='t' AND task_revision=1")
    after = time.time()
    ended = _holds(db, rev=1)[0]['ended_at']
    assert before - 1 <= ended <= after + 1


def test_v9_reconciliation_repairs_cancelled_binding(db):
    _task_rev(db, 't', 1, 'eligible')
    q = ask(db, 'design_flaw', affected_tasks=['t'])
    db.execute('DROP TRIGGER holds_end_on_supersession')
    db.execute("UPDATE decisions SET status='cancelled' WHERE question_id=?", (q,))
    _task_rev(db, 't', 2, 'eligible')
    assert _holds(db, rev=1)[0]['ended_at'] is None
    assert migrate(db) == []
    old = _holds(db, rev=1)[0]
    assert old['ended_at'] is not None and old['released_at'] is None
    assert reports._reask_holds(db, 'p') == {}
    assert _rev_status(db, 't') == {1: 'waiting', 2: 'eligible'}


def test_existing_v9_database_reconciles_superseded_hold(db):
    db.execute('DROP TRIGGER holds_end_on_supersession')
    _task_rev(db, 't', 1, 'waiting')
    db.execute("INSERT INTO holds (project_id,task_id,task_revision,revision_id,"
               "generation,created_at) VALUES ('p','t',1,'t:1',1,'0')")
    _task_rev(db, 't', 2, 'eligible')
    assert migrate(db) == []
    old = _holds(db, rev=1)[0]
    assert old['ended_at'] is not None and old['released_at'] is None
    assert db.execute("SELECT 1 FROM sqlite_master WHERE type='trigger'"
                      " AND name='holds_end_on_supersession'").fetchone()


def test_leave_waiting_trigger_ends_live_hold(db):
    """The tasks trigger ends a live hold the moment its revision
    leaves 'waiting' by ANY path — recorded as ended_at, never as
    released_at while bound questions are still unanswered."""
    _task_rev(db, 't', 1, 'in_progress', fence=101)
    q = ask(db, 'design_flaw', affected_tasks=['t'])
    h = _holds(db)[0]
    assert h["released_at"] is None and h["ended_at"] is None
    db.execute("UPDATE tasks SET status='eligible' WHERE task_id='t'"
               " AND task_revision=1")
    h = _holds(db)[0]
    assert h["ended_at"] is not None
    assert h["released_at"] is None
    # the ended hold is no longer live: the bound question's answer
    # cannot release anything and is recorded plainly
    decisions.answer(db, q, text='x', answered_by='owner', now=2)
    assert _rev_status(db, 't') == {1: 'eligible'}
    h = _holds(db)[0]
    assert h["released_at"] is None and h["ended_at"] is not None


def test_delete_waiting_trigger_ends_live_hold(db):
    """A revision row deleted while 'waiting' ends its live hold the
    same way — the episode is over whatever the path."""
    _task_rev(db, 't', 1, 'in_progress', fence=101)
    ask(db, 'design_flaw', affected_tasks=['t'])
    db.execute("DELETE FROM tasks WHERE task_id='t' AND task_revision=1")
    h = _holds(db)[0]
    assert h["ended_at"] is not None
    assert h["released_at"] is None


# ------------------------------- D-108: durable hold rows

def test_park_creates_one_hold_row_bound_to_question(db):
    """A design_flaw question that parks a live revision opens exactly
    one hold row — generation 1, released_at NULL — and the question is
    immutably bound to that hold_id at creation."""
    _task_rev(db, 't', 1, 'in_progress', fence=101)
    q = ask(db, 'design_flaw', affected_tasks=['t'])
    holds = _holds(db)
    assert len(holds) == 1
    h = holds[0]
    assert (h["task_id"], h["task_revision"], h["generation"]) == \
        ('t', 1, 1)
    assert h["released_at"] is None and h["ended_at"] is None
    assert h["revision_id"] == 't:1'
    assert _hold_of(db, q) == h["hold_id"]


def test_joint_custody_shares_one_hold_id(db):
    """A question asked while the revision already waits under a live
    hold binds the SAME hold_id — joint custody — and no new hold row
    is opened."""
    _task_rev(db, 't', 1, 'in_progress', fence=101)
    q1 = ask(db, 'design_flaw', affected_tasks=['t'])
    q2 = ask(db, 'design_flaw', affected_tasks=['t'])
    assert _hold_of(db, q1) == _hold_of(db, q2)
    assert len(_holds(db)) == 1


def test_joint_custody_release_requires_every_bound_answer(db):
    """Both answer orders: the hold releases only when every question
    bound to it is answered — answering one of two leaves the revision
    waiting, answering the last frees it."""
    for first in (0, 1):
        db.execute("DELETE FROM tasks")
        db.execute("DELETE FROM decisions")
        db.execute("DELETE FROM holds")
        _task_rev(db, 't', 1, 'in_progress', fence=101)
        q1 = ask(db, 'design_flaw', affected_tasks=['t'])
        q2 = ask(db, 'design_flaw', affected_tasks=['t'])
        order = (q1, q2) if first == 0 else (q2, q1)
        decisions.answer(db, order[0], text='x', answered_by='owner',
                         now=2)
        assert _rev_status(db, 't') == {1: 'waiting'}
        assert _holds(db)[0]["released_at"] is None
        decisions.answer(db, order[1], text='x', answered_by='owner',
                         now=3)
        assert _rev_status(db, 't') == {1: 'eligible'}
        h = _holds(db)[0]
        assert h["released_at"] is not None


def test_new_generation_never_reuses_released_hold(db):
    """A fresh park of the same revision opens generation prev+1; the
    released hold row stays durable and is never reused."""
    _task_rev(db, 't', 1, 'in_progress', fence=101)
    q1 = ask(db, 'design_flaw', affected_tasks=['t'])
    decisions.answer(db, q1, text='x', answered_by='owner', now=2)
    assert _rev_status(db, 't') == {1: 'eligible'}
    q2 = ask(db, 'design_flaw', affected_tasks=['t'])
    holds = _holds(db)
    assert len(holds) == 2
    assert [h["generation"] for h in holds] == [1, 2]
    assert holds[0]["released_at"] is not None
    assert holds[1]["released_at"] is None
    assert _hold_of(db, q2) == holds[1]["hold_id"]
    decisions.answer(db, q2, text='x', answered_by='owner', now=3)
    assert _rev_status(db, 't') == {1: 'eligible'}


def test_old_answered_binding_cannot_release_later_hold(db):
    """M6D-D106 counterexample, durable: a question answered under one
    hold generation can never release a later hold of the same
    revision — the new question bound to generation 2 must be answered
    itself."""
    _task_rev(db, 't', 1, 'in_progress', fence=101)
    q1 = ask(db, 'design_flaw', affected_tasks=['t'])
    decisions.answer(db, q1, text='x', answered_by='owner', now=2)
    assert _rev_status(db, 't') == {1: 'eligible'}
    # a second hold generation parks the revision again; q1's spent
    # answer must not free it
    q2 = ask(db, 'design_flaw', affected_tasks=['t'])
    assert _rev_status(db, 't') == {1: 'waiting'}
    assert _hold_of(db, q2) != _hold_of(db, q1)
    # re-evaluating generation 1 is a no-op even now
    decisions._evaluate_hold(db, _hold_of(db, q1), now=3)
    assert _rev_status(db, 't') == {1: 'waiting'}
    decisions.answer(db, q2, text='x', answered_by='owner', now=4)
    assert _rev_status(db, 't') == {1: 'eligible'}


def test_interrupted_hold_answer_never_releases_later_wait(db):
    """M6E lead repro, leg 2 (D-108): a bound question's wait episode
    ends when the revision leaves 'waiting' — the trigger ends the
    hold rather than releasing it. A later, unrelated wait of the same
    revision is a different episode: answering the old bound question
    releases nothing."""
    _task_rev(db, 't', 1, 'eligible')
    q = ask(db, 'design_flaw', affected_tasks=['t'])
    h1 = _hold_of(db, q)
    # the wait is interrupted and a later, unrelated wait begins —
    # both transitions bypass the coordinator entirely
    db.execute("UPDATE tasks SET status='eligible' WHERE task_id='t'")
    h = _holds(db)[0]
    assert h["ended_at"] is not None and h["released_at"] is None
    db.execute("UPDATE tasks SET status='waiting' WHERE task_id='t'")
    decisions.answer(db, q, text='ok', answered_by='owner', now=2)
    assert _rev_status(db, 't') == {1: 'waiting'}
    # the ended hold stays ended and unreleased; the later wait is
    # unowned and remains so
    h = _holds(db)[0]
    assert h["ended_at"] is not None and h["released_at"] is None
    assert _live_hold(db, 't', 1) is None


def _live_hold(conn, task_id, rev):
    return conn.execute(
        "SELECT * FROM holds WHERE task_id=? AND task_revision=?"
        " AND released_at IS NULL AND ended_at IS NULL",
        (task_id, rev)).fetchone()


def test_ask_on_wait_claimed_by_unanswered_row_binds_nothing(db):
    """M6E lead repro, leg 1 (D-108): a revision waiting under an open
    unbound question's fail-closed claim is that question's wait — a
    new question must bind nothing and can never release it; no
    authority is inferred from the legacy row."""
    _task_rev(db, 't', 1, 'waiting')
    _insert_open_decision(db, 'Q-legacy')
    q = ask(db, 'design_flaw', affected_tasks=['t'])
    assert _hold_of(db, q) is None
    assert _holds(db) == []
    assert _subject_kind(db, q) == 'task'
    decisions.answer(db, q, text='ok', answered_by='owner', now=2)
    assert _rev_status(db, 't') == {1: 'waiting'}


def _subject_kind(conn, qid):
    row = conn.execute(
        "SELECT payload FROM events WHERE kind='decision.asked'"
        " AND json_extract(payload,'$.question_id')=?",
        (qid,)).fetchone()
    return json.loads(row["payload"])["subject"]["kind"]


def test_ask_on_bare_wait_binds_nothing(db):
    """A revision merely 'waiting' under no claim at all is not bound:
    waiting is never a binding (D-99/D-108), so the question takes the
    task subject, parks nothing, and its answer releases nothing."""
    _task_rev(db, 't', 1, 'waiting')
    q = ask(db, 'design_flaw', affected_tasks=['t'])
    assert _hold_of(db, q) is None
    assert _holds(db) == []
    assert _subject_kind(db, q) == 'task'
    decisions.answer(db, q, text='ok', answered_by='owner', now=2)
    assert _rev_status(db, 't') == {1: 'waiting'}


def test_unbound_answer_never_releases(db):
    """A row with no hold binding — legacy, migrated, pre-D-108 — can
    never release anything: its answer retains a fail-closed latch and
    every still-waiting revision stays held. D-113: there is no
    ask-time adoption — a later question binds nothing, so the
    retained latch grips until the coordinator's own close authority
    ends the wait."""
    _task_rev(db, 't', 1, 'waiting', created='0')
    _insert_open_decision(db, 'Q-legacy')
    decisions.answer(db, 'Q-legacy', text='ok', answered_by='owner',
                     now=2)
    assert _rev_status(db, 't') == {1: 'waiting'}
    assert db.execute(
        "SELECT status FROM decisions WHERE question_id='Q-legacy'"
    ).fetchone()[0] == 'open'
    # no adoption: the new question binds nothing and can never
    # release anything — the wait stays held
    q = ask(db, 'design_flaw', affected_tasks=['t'])
    assert _hold_of(db, q) is None
    assert _subject_kind(db, q) == 'task'
    decisions.answer(db, q, text='go', answered_by='owner', now=3)
    assert _rev_status(db, 't') == {1: 'waiting'}
    # the remaining exit is the coordinator's own close authority,
    # which discharges the retained latch
    ask(db, 'technical', default_action='cancel', affected_tasks=['t'])
    assert _rev_status(db, 't') == {1: 'closed'}
    assert db.execute(
        "SELECT status FROM decisions WHERE question_id='Q-legacy'"
    ).fetchone()[0] == 'answered'


def test_adopted_wait_releases_only_after_bound_answer(
        tmp_path, monkeypatch):
    """D-113/D-115: migration 9 is the only adoption path — a revision
    waiting when it runs gets exactly one generation-1 hold; a question
    with unambiguous recorded history binds it immutably.
    Questions asked later take joint custody of that live hold
    through the normal D-108 path; the wait releases only once every
    question bound to the hold — migrated and post-migration alike —
    is answered. An already-answered row at migration stays unbound
    and never participates."""
    conn = connect(str(tmp_path))
    try:
        v8 = {k: v for k, v in dbmod.MIGRATIONS.items() if k <= 8}
        monkeypatch.setattr(dbmod, "MIGRATIONS", v8)
        assert migrate(conn) == [1, 2, 3, 4, 5, 6, 7, 8]
        conn.execute(
            "INSERT INTO projects (project_id, owner, goal_revision,"
            " created_at) VALUES ('p','o','1','0')")
        _task_rev(conn, 't', 1, 'waiting', created='0')
        _insert_open_decision(conn, 'Q-legacy')
        # an already-answered row at migration stays unbound forever
        conn.execute(
            "INSERT INTO decisions (question_id,project_id,"
            "decision_class,owner,affected_tasks,status,answer,"
            "answered_by,answered_at,created_at) VALUES ('Q-old','p',"
            "'design_flaw','o','[\"t\"]','answered','ok','o','1','1')")
        _asked_event(conn, "Q-legacy", {"t": [1]})
        monkeypatch.undo()
        assert migrate(conn) == list(range(9, 17))
        hold = _live_hold(conn, 't', 1)
        assert hold is not None and hold["generation"] == 1
        assert _hold_of(conn, 'Q-legacy') == hold["hold_id"]
        assert _hold_of(conn, 'Q-old') is None
        # questions asked after migration take joint custody of the
        # migrated live hold — no new hold row is opened
        q1 = decisions.ask(conn, project_id='p',
                           decision_class='design_flaw', owner='o',
                           affected_tasks=['t'], now=2)
        q2 = decisions.ask(conn, project_id='p',
                           decision_class='design_flaw', owner='o',
                           affected_tasks=['t'], now=3)
        assert _hold_of(conn, q1) == _hold_of(conn, q2) == \
            hold["hold_id"]
        assert len(_holds(conn)) == 1
        # the wait frees only once every bound question — migrated
        # legacy row included — is answered
        decisions.answer(conn, q1, text='x', answered_by='owner', now=4)
        assert _rev_status(conn, 't') == {1: 'waiting'}
        decisions.answer(conn, q2, text='x', answered_by='owner', now=5)
        assert _rev_status(conn, 't') == {1: 'waiting'}
        decisions.answer(conn, 'Q-legacy', text='ok', answered_by='o',
                         now=6)
        assert _rev_status(conn, 't') == {1: 'eligible'}
        assert _holds(conn)[0]["released_at"] is not None
        assert conn.execute(
            "SELECT status FROM decisions WHERE question_id='Q-legacy'"
        ).fetchone()["status"] == 'answered'
    finally:
        conn.close()


@pytest.mark.parametrize("order", [(0, 1), (1, 0)])
def test_migrated_overlap_releases_only_on_bound_answer(tmp_path, monkeypatch, order):
    conn = connect(str(tmp_path))
    v8 = {k: v for k, v in dbmod.MIGRATIONS.items() if k <= 8}
    monkeypatch.setattr(dbmod, "MIGRATIONS", v8)
    migrate(conn)
    conn.execute("INSERT INTO projects (project_id,owner,goal_revision,created_at) VALUES ('p','o','1','0')")
    _task_rev(conn, 't', 1, 'waiting')
    _insert_open_decision(conn, 'Q-bound')
    _insert_open_decision(conn, 'Q-legacy')
    _asked_event(conn, 'Q-bound', {'t': [1]})
    monkeypatch.undo()
    migrate(conn)
    assert _hold_of(conn, 'Q-bound') is not None
    assert _hold_of(conn, 'Q-legacy') is None
    pair = ('Q-bound', 'Q-legacy')
    for i, index in enumerate(order):
        decisions.answer(conn, pair[index], text='x', answered_by='o', now=2+i)
        expected = 'eligible' if 0 in order[:i+1] else 'waiting'
        assert _rev_status(conn, 't') == {1: expected}
    conn.close()


@pytest.mark.parametrize('history', [None, {}, {'t': []}, {'t': [1, 2]},
                                     {'t': [1], 'u': [1]}, {'t': [2]}, {'u': [1]}, {'t': '1'},
                                     {'t': [True]}, 'duplicate'])
def test_migration_unproven_history_requires_reask(tmp_path, monkeypatch, history):
    conn = connect(str(tmp_path))
    monkeypatch.setattr(dbmod, 'MIGRATIONS', {k: v for k, v in dbmod.MIGRATIONS.items() if k <= 8})
    migrate(conn)
    conn.execute("INSERT INTO projects (project_id,owner,goal_revision,created_at) VALUES ('p','o','1','0')")
    _task_rev(conn, 't', 1, 'waiting')
    _insert_open_decision(conn, 'Q-legacy')
    if history == 'duplicate':
        _asked_event(conn, 'Q-legacy', {'t': [1]})
        _asked_event(conn, 'Q-legacy', {'t': [1]})
    elif history is not None:
        _asked_event(conn, 'Q-legacy', history)
    monkeypatch.undo()
    assert migrate(conn) == list(range(9, 17))
    assert migrate(conn) == []
    assert _hold_of(conn, 'Q-legacy') is None
    decisions._evaluate_hold(conn, _holds(conn)[0]['hold_id'], 2)
    assert _holds(conn)[0]['released_at'] is None
    decisions.answer(conn, 'Q-legacy', text='ok', answered_by='o', now=2)
    assert _rev_status(conn, 't') == {1: 'waiting'}
    assert _holds(conn)[0]['released_at'] is None
    q = decisions.ask(conn, project_id='p', decision_class='design_flaw', owner='o', affected_tasks=['t'], now=3)
    assert _hold_of(conn, q) == _holds(conn)[0]['hold_id']
    decisions.answer(conn, q, text='ok', answered_by='o', now=4)
    assert _rev_status(conn, 't') == {1: 'eligible'}
    conn.close()


def test_post_migration_unbound_question_neither_gates_nor_releases(
        db):
    """D-115: a question recorded after migration 9 without a binding
    — never adopted at ask time, never migrated — neither gates a
    bound release nor releases anything itself: the bound answer
    frees its own hold while the unbound row is still open, and the
    unbound answer moves nothing."""
    _task_rev(db, 't', 1, 'in_progress', fence=101)
    q = ask(db, 'design_flaw', affected_tasks=['t'])
    _insert_open_decision(db, 'Q-late')
    assert _hold_of(db, 'Q-late') is None
    decisions.answer(db, q, text='x', answered_by='owner', now=2)
    # the open unbound row does not gate the bound release
    assert _rev_status(db, 't') == {1: 'eligible'}
    assert _holds(db)[0]["released_at"] is not None
    # ... and its own answer releases nothing
    decisions.answer(db, 'Q-late', text='x', answered_by='owner', now=3)
    assert _rev_status(db, 't') == {1: 'eligible'}


def test_wait_without_live_hold_stays_held(db):
    """M6E-retained-legacy-repro (D-113): a revision waiting under no
    live hold — never adopted at ask time — stays held: the new
    question binds nothing, its answer releases nothing, and the
    answered legacy row's retained latch keeps the grip."""
    _task_rev(db, 't', 1, 'waiting', created='0')
    _insert_open_decision(db, 'Q-legacy')
    decisions.answer(db, 'Q-legacy', text='ok', answered_by='o', now=1)
    question = ask(db, 'design_flaw', affected_tasks=['t'])
    assert _hold_of(db, question) is None
    assert _live_hold(db, 't', 1) is None
    decisions.answer(db, question, text='ok', answered_by='o', now=3)
    assert _rev_status(db, 't') == {1: 'waiting'}


def test_spend_answer_never_touches_holds(db):
    """A spend question binds a dispatch, not a hold: its answer alters
    no revision state and releases no hold."""
    db.execute(
        "UPDATE projects SET spend_limit_usd=5 WHERE project_id='p'")
    _task_rev(db, 't', 1, 'eligible')
    qs = ask(db, 'spend_over_limit', affected_tasks=['t'],
             projected_spend_usd=9)
    assert _hold_of(db, qs) is None
    assert _holds(db) == []
    decisions.answer(db, qs, text='raise it', answered_by='owner', now=2)
    assert _rev_status(db, 't') == {1: 'eligible'}
    # even parked next to a live hold, the spend answer leaves it alone
    q = ask(db, 'design_flaw', affected_tasks=['t'])
    _insert_open_decision(db, 'Q-sp2', cls='spend_over_limit')
    decisions.answer(db, 'Q-sp2', text='x', answered_by='owner', now=3)
    assert _rev_status(db, 't') == {1: 'waiting'}
    h = _holds(db)[0]
    assert h["released_at"] is None
    decisions.answer(db, q, text='ok', answered_by='owner', now=4)
    assert _rev_status(db, 't') == {1: 'eligible'}


def test_answer_cas_refuses_second_answer(db):
    """The compare-and-set write refuses a second answer and preserves
    the first — and the already-released hold cannot be re-evaluated."""
    _task_rev(db, 't', 1, 'in_progress', fence=101)
    q = ask(db, 'design_flaw', affected_tasks=['t'])
    decisions.answer(db, q, text='first', answered_by='owner', now=2)
    with pytest.raises(Conflict):
        decisions.answer(db, q, text='second', answered_by='owner',
                         now=3)
    row = db.execute(
        "SELECT answer,answered_at FROM decisions WHERE question_id=?",
        (q,)).fetchone()
    assert (row["answer"], row["answered_at"]) == ('first', 2)
    assert _rev_status(db, 't') == {1: 'eligible'}


def test_binding_is_immutable(db):
    """The question→hold binding is written once at creation and never
    rewritten: answers, later holds and new generations leave every
    question's hold_id untouched."""
    _task_rev(db, 't', 1, 'in_progress', fence=101)
    q1 = ask(db, 'design_flaw', affected_tasks=['t'])
    h1 = _hold_of(db, q1)
    decisions.answer(db, q1, text='x', answered_by='owner', now=2)
    q2 = ask(db, 'design_flaw', affected_tasks=['t'])
    assert _hold_of(db, q1) == h1
    assert _hold_of(db, q2) is not None and _hold_of(db, q2) != h1


def test_coordinator_resume_respects_live_hold(db):
    """The coordinator's own resume authority is not a released hold:
    a merely-waiting revision frees, but a live hold row on the
    revision is an open hold claim that blocks it (D-108)."""
    _task_rev(db, 'u', 1, 'waiting', created='0')
    ask(db, 'technical', default_action='resume', affected_tasks=['u'])
    assert _rev_status(db, 'u') == {1: 'eligible'}
    _task_rev(db, 't', 1, 'waiting', created='0')
    db.execute(
        "INSERT INTO holds (project_id,task_id,task_revision,"
        "revision_id,generation,created_at,released_at,ended_at)"
        " VALUES ('p','t',1,'t:1',1,'0',NULL,NULL)")
    ask(db, 'technical', default_action='resume', affected_tasks=['t'])
    assert _rev_status(db, 't') == {1: 'waiting'}


def test_cancel_default_closes_task_holds(db):
    """A cancel default closes the task's non-terminal revisions and
    ENDS their live holds — ended, never released — so no bound answer
    can resurrect them."""
    _task_rev(db, 't', 1, 'in_progress', fence=101)
    q = ask(db, 'design_flaw', affected_tasks=['t'])
    ask(db, 'technical', default_action='cancel', affected_tasks=['t'])
    assert _rev_status(db, 't') == {1: 'closed'}
    h = _holds(db)[0]
    assert h["ended_at"] is not None and h["released_at"] is None
    decisions.answer(db, q, text='x', answered_by='owner', now=3)
    assert _rev_status(db, 't') == {1: 'closed'}


def test_superseded_bound_revision_stays_parked(db):
    """A superseded revision's bound hold ends without release."""
    _task_rev(db, 't', 1, 'in_progress', fence=101)
    q = ask(db, 'design_flaw', affected_tasks=['t'])
    _task_rev(db, 't', 2, 'waiting', created='5')
    decisions.answer(db, q, text='x', answered_by='owner', now=6)
    assert _rev_status(db, 't') == {1: 'waiting', 2: 'waiting'}
    assert _holds(db)[0]["released_at"] is None
    assert _holds(db)[0]["ended_at"] is not None


def test_answered_other_task_question_leaves_hold(db):
    """An answer releases only the hold it was bound to: a bound
    question on another task's hold leaves this hold untouched."""
    _task_rev(db, 't', 1, 'in_progress', fence=101)
    _task_rev(db, 'u', 1, 'in_progress', fence=102)
    qt = ask(db, 'design_flaw', affected_tasks=['t'])
    qu = ask(db, 'design_flaw', affected_tasks=['u'])
    decisions.answer(db, qu, text='x', answered_by='owner', now=2)
    assert _rev_status(db, 't') == {1: 'waiting'}
    assert _rev_status(db, 'u') == {1: 'eligible'}
    assert _holds(db, 't')[0]["released_at"] is None
    assert _holds(db, 'u')[0]["released_at"] is not None
    decisions.answer(db, qt, text='x', answered_by='owner', now=3)
    assert _rev_status(db, 't') == {1: 'eligible'}


def test_ended_hold_never_becomes_released(db):
    """An interrupted hold is ended, not released: even after every
    question bound to it is answered, released_at stays NULL — release
    is the discharge of a live wait, and this wait is already over."""
    _task_rev(db, 't', 1, 'in_progress', fence=101)
    q1 = ask(db, 'design_flaw', affected_tasks=['t'])
    q2 = ask(db, 'design_flaw', affected_tasks=['t'])
    db.execute("UPDATE tasks SET status='eligible' WHERE task_id='t'")
    decisions.answer(db, q1, text='x', answered_by='owner', now=2)
    decisions.answer(db, q2, text='x', answered_by='owner', now=3)
    h = _holds(db)[0]
    assert h["ended_at"] is not None and h["released_at"] is None
    assert _rev_status(db, 't') == {1: 'eligible'}


def test_release_survives_restart(tmp_path):
    """The hold row and binding are durable: a coordinator restart
    between ask and answer changes nothing — the same hold still
    gates the same wait."""
    conn = connect(str(tmp_path))
    migrate(conn)
    conn.execute("INSERT INTO projects (project_id,owner,goal_revision,"
                 "created_at) VALUES ('p','o','1','0')")
    _task_rev(conn, 't', 1, 'in_progress', fence=101, created='0')
    q = decisions.ask(conn, project_id='p', decision_class='design_flaw',
                      owner='o', affected_tasks=['t'], now=1)
    h1 = _hold_of(conn, q)
    conn.close()
    conn2 = connect(str(tmp_path))
    try:
        assert _hold_of(conn2, q) == h1
        decisions.answer(conn2, q, text='ok', answered_by='owner', now=2)
        assert _rev_status(conn2, 't') == {1: 'eligible'}
        assert _holds(conn2)[0]["released_at"] is not None
    finally:
        conn2.close()
