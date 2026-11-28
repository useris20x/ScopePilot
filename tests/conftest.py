import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent))

from scopepilot import scheduler
from scopepilot.clock import FakeClock
from scopepilot.db import connect, migrate
from scopepilot.runners import FakeRunner


@pytest.fixture
def env(tmp_path):
    data_dir = str(tmp_path / "data")
    conn = connect(data_dir)
    clock = FakeClock()
    migrate(conn, clock)
    scheduler.ensure_worker_slots(conn, 2)
    runner = FakeRunner(str(tmp_path / "runner.json"))
    return SimpleNamespace(
        data_dir=data_dir, conn=conn, clock=clock, runner=runner,
        tmp_path=tmp_path,
    )
