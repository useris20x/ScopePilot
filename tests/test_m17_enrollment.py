"""M17-T1 AC-L2: enrollment-time sandbox path data."""

import json

import pytest

from scopepilot import accounts, cli
from scopepilot.clock import FakeClock
from scopepilot.db import connect, migrate


def _enroll(conn, account_id, **kwargs):
    accounts.enroll(conn, account_id=account_id, provider="prov",
                    harness="har", alias=account_id, owner="owner",
                    now=0.0, **kwargs)


def _paths(conn, account_id):
    row = conn.execute(
        "SELECT sandbox_ro_paths, sandbox_rw_paths FROM accounts"
        " WHERE account_id=?", (account_id,)).fetchone()
    return (json.loads(row["sandbox_ro_paths"]),
            json.loads(row["sandbox_rw_paths"]))


@pytest.mark.unit
def test_ac_l2_unit_enroll_stores_repeatable_sandbox_paths(env):
    """AC-L2 API: enroll persists declared ro/rw sandbox path lists in
    order, while omitting them preserves the compatible empty default."""
    _enroll(env.conn, "acct-paths",
            sandbox_ro_paths=["/opt/toolchain", "/usr/local/share"],
            sandbox_rw_paths=["/home/operator/.cache/tool"])

    assert _paths(env.conn, "acct-paths") == (
        ["/opt/toolchain", "/usr/local/share"],
        ["/home/operator/.cache/tool"])

    _enroll(env.conn, "acct-plain")
    assert _paths(env.conn, "acct-plain") == ([], [])


@pytest.mark.unit
def test_ac_l2_unit_enroll_rejects_invalid_paths(env):
    """AC-L2 API boundary: the stored JSON list cannot silently change
    shape or carry a path the sandbox cannot bind unambiguously."""
    for kwargs in ({"sandbox_ro_paths": ["/ok", 1]},
                   {"sandbox_rw_paths": [""]},
                   {"sandbox_rw_paths": ["relative/path"]},
                   {"sandbox_ro_paths": "not-a-list"}):
        with pytest.raises(ValueError):
            _enroll(env.conn, "acct-bad", **kwargs)
    assert env.conn.execute(
        "SELECT COUNT(*) FROM accounts WHERE account_id='acct-bad'"
    ).fetchone()[0] == 0


@pytest.mark.unit
def test_ac_l2_unit_migration_adds_sandbox_path_columns(tmp_path):
    """AC-L2 migration: an existing database in the pre-AC-L2 shape
    gains both additive columns as empty JSON lists, rows survive, and
    post-migration enrollment can declare the paths. The repair is
    idempotent and preserves the recorded 1..15 migration lineage."""
    conn = connect(str(tmp_path / "data"))
    clock = FakeClock()
    assert migrate(conn, clock) == list(range(1, 17))
    conn.execute("ALTER TABLE accounts DROP COLUMN sandbox_ro_paths")
    conn.execute("ALTER TABLE accounts DROP COLUMN sandbox_rw_paths")
    conn.execute(
        "INSERT INTO accounts (account_id, provider, harness, alias,"
        " authorized_owner, created_at)"
        " VALUES ('legacy', 'prov', 'har', 'legacy-alias', 'owner', '0')")
    assert "sandbox_ro_paths" not in {
        r[1] for r in conn.execute("PRAGMA table_info(accounts)")}

    assert migrate(conn, clock) == []
    assert migrate(conn, clock) == []
    row = conn.execute(
        "SELECT provider, sandbox_ro_paths, sandbox_rw_paths FROM accounts"
        " WHERE account_id='legacy'").fetchone()
    assert row["provider"] == "prov"
    assert json.loads(row["sandbox_ro_paths"]) == []
    assert json.loads(row["sandbox_rw_paths"]) == []

    _enroll(conn, "new", sandbox_ro_paths=["/ro"],
            sandbox_rw_paths=["/rw"])
    assert _paths(conn, "new") == (["/ro"], ["/rw"])
    conn.close()

    reopened = connect(str(tmp_path / "data"))
    assert migrate(reopened, clock) == []
    assert _paths(reopened, "new") == (["/ro"], ["/rw"])
    reopened.close()


@pytest.mark.integration
def test_ac_l2_integration_cli_enroll_repeatable_sandbox_paths(env, capsys):
    """AC-L2 CLI integration: repeatable --sandbox-ro/--sandbox-rw flags
    enroll through the real sqlite data dir and remain visible through
    account show without disturbing the existing enrollment fields."""
    rc = cli.main([
        "--data-dir", env.data_dir, "account", "enroll",
        "--id", "acct-cli", "--alias", "acct-cli-alias",
        "--provider", "prov", "--harness", "har", "--owner", "owner",
        "--sandbox-ro", "/opt/ro-one",
        "--sandbox-ro", "/opt/ro-two",
        "--sandbox-rw", "/home/operator/.cache/rw",
    ])
    assert rc == 0
    capsys.readouterr()

    assert _paths(env.conn, "acct-cli") == (
        ["/opt/ro-one", "/opt/ro-two"],
        ["/home/operator/.cache/rw"])

    rc = cli.main(["--data-dir", env.data_dir, "account", "show",
                   "--id", "acct-cli"])
    assert rc == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["account_id"] == "acct-cli"
    assert json.loads(shown["sandbox_ro_paths"]) == [
        "/opt/ro-one", "/opt/ro-two"]
    assert json.loads(shown["sandbox_rw_paths"]) == [
        "/home/operator/.cache/rw"]


@pytest.mark.integration
def test_m23_d253_upgrade_version_15_applies_16_once(tmp_path, monkeypatch):
    from scopepilot import db

    conn = connect(str(tmp_path / "data"))
    clock = FakeClock()
    with monkeypatch.context() as patch:
        patch.setattr(db, "MIGRATIONS", {k: v for k, v in db.MIGRATIONS.items() if k <= 15})
        assert migrate(conn, clock) == list(range(1, 16))
    conn.execute(
        "INSERT INTO accounts (account_id, provider, harness, alias,"
        " authorized_owner, created_at) VALUES ('old', 'prov', 'har', 'alias', 'owner', '0')")
    assert migrate(conn, clock) == [16]
    assert migrate(conn, clock) == []
    assert [r[0] for r in conn.execute(
        "SELECT version FROM schema_migrations ORDER BY version")] == list(range(1, 17))
    assert conn.execute("SELECT provider FROM accounts WHERE account_id='old'").fetchone()[0] == 'prov'
    assert 'threats' in {r[1] for r in conn.execute('PRAGMA table_info(tasks)')}
    assert conn.execute("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='lessons'").fetchone()[0] == 1
    conn.close()
