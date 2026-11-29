import json
import sys

import pytest

from scopepilot import decisions, notify
from scopepilot.db import connect, migrate, tx


@pytest.fixture
def db(tmp_path):
    conn = connect(str(tmp_path))
    migrate(conn)
    conn.execute("INSERT INTO projects (project_id, owner, goal_revision, created_at) VALUES ('p','o','1','0')")
    yield conn
    conn.close()


def ask(db, cls, **kwargs):
    return decisions.ask(db, project_id="p", decision_class=cls, owner="o",
                         default_action="continue", now=1, **kwargs)


def test_route_and_spend(db, tmp_path):
    q = ask(db, "technical", reason="safe")
    row = db.execute("SELECT * FROM decisions WHERE question_id=?", (q,)).fetchone()
    assert (row["status"], row["answer"], row["answered_by"], row["reason"]) == ("defaulted", "continue", "coordinator", "safe")
    db.execute("UPDATE projects SET spend_limit_usd=10 WHERE project_id='p'")
    under = ask(db, "spend_over_limit", projected_spend_usd=10)
    over = ask(db, "spend_over_limit", projected_spend_usd=10.01)
    design = ask(db, "design_flaw")
    assert db.execute("SELECT status FROM decisions WHERE question_id=?", (under,)).fetchone()[0] == "defaulted"
    lines = [json.loads(x) for x in (tmp_path / 'outbox/owner.jsonl').read_text().splitlines()]
    assert {x['question_id'] for x in lines} == {over, design}
    notify.retry(db, now=2)
    assert len((tmp_path / 'outbox/owner.jsonl').read_text().splitlines()) == 2
    with pytest.raises(ValueError):
        ask(db, "unknown")
    with pytest.raises(ValueError):
        ask(db, "spend_over_limit", projected_spend_usd=float('nan'))
    decisions.apply_due_defaults(db, now=100)
    assert db.execute("SELECT status FROM decisions WHERE question_id=?", (design,)).fetchone()[0] == 'open'
    decisions.answer(db, design, text='fix', answered_by='owner', now=101)
    assert db.execute("SELECT status FROM decisions WHERE question_id=?", (design,)).fetchone()[0] == 'answered'


def test_command_failure_and_retry(db, tmp_path):
    script = tmp_path / 'sink.py'
    output = tmp_path / 'delivered'
    script.write_text("import pathlib,sys\np=pathlib.Path(sys.argv[1])\nif not p.exists(): sys.exit(1)\np.write_text(sys.stdin.read())\n")
    policy = {"notification_command": [sys.executable, str(script), str(output)]}
    db.execute("UPDATE projects SET policy=? WHERE project_id='p'", (json.dumps(policy),))
    q = ask(db, 'design_flaw')
    row = db.execute("SELECT * FROM notifications").fetchone()
    assert row['status'] == 'pending' and row['last_error'] and row['attempts'] == 1
    output.touch()
    decisions.apply_due_defaults(db, now=2)
    assert json.loads(output.read_text())['question_id'] == q
    assert db.execute("SELECT status FROM notifications").fetchone()[0] == 'delivered'


def test_transaction_rollback_discards_notification(db):
    with pytest.raises(RuntimeError):
        with tx(db):
            notify.send(db, 'owner_question', {'question_id': 'q', 'project_id': 'p'}, now=1)
            raise RuntimeError()
    assert db.execute('SELECT count(*) FROM notifications').fetchone()[0] == 0
