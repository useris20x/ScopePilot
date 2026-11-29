import os
import stat

import pytest

from scopepilot.db import connect, migrate
from scopepilot.clock import FakeClock

pytestmark = pytest.mark.smoke


def test_s1_migrations_twice_and_permissions(tmp_path):
    """S1: empty DB, migrations run twice, stable schema, dir perms."""
    data_dir = str(tmp_path / "data")
    conn = connect(data_dir)
    clock = FakeClock()
    assert migrate(conn, clock) == [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
    assert migrate(conn, clock) == []          # idempotent second run
    versions = [r[0] for r in conn.execute(
        "SELECT version FROM schema_migrations")]
    assert versions == [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
    tables = {r[0] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table'")}
    for expected in ("projects", "accounts", "account_grants", "pools",
                     "tasks", "attempts", "fences", "account_slots",
                     "worker_slots", "dispatch_intents", "submissions",
                     "events", "check_definitions", "check_results",
                     "verdicts", "decisions"):
        assert expected in tables
    assert stat.S_IMODE(os.stat(data_dir).st_mode) == 0o700
    conn.close()

    conn2 = connect(data_dir)                  # reopen: schema still stable
    assert migrate(conn2, FakeClock()) == []
    conn2.close()
