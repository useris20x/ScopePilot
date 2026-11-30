"""M8A-COMPARE-CLI: AC-C1 `scopepilot shadow compare` CLI wiring.

AC-C1: ``scopepilot shadow compare P --ledger LEDGER`` calls
``shadow_compare.compare_project`` over the real sqlite data dir,
prints a JSON summary carrying the report paths, writes the
deterministic JSON + markdown report under
``<data_dir>/shadow-compare/`` with mismatches first, and leaves the
source ledger byte- and mtime-identical. The sibling ``import
team-run`` command is unchanged. Ledgers and shadow.decision events
are synthetic fixtures and carry no secrets or real prompt content.
"""

import json
import os

import pytest

from scopepilot import cli
from helpers import make_project
from test_m8a_compare import _attempt, _ledger, _shadow, _task


@pytest.mark.unit
def test_ac_c1_unit_cli_argparse_and_error_paths(env, capsys):
    """Unit: ``compare`` requires a project and --ledger; an unknown
    project or malformed ledger exits 2 on stderr and writes no
    report directory."""
    ledger = _ledger(env.tmp_path, {"T-a": _task()})
    with pytest.raises(SystemExit) as exc:
        cli.main(["--data-dir", env.data_dir, "shadow", "compare", "p1"])
    assert exc.value.code == 2
    capsys.readouterr()

    rc = cli.main(["--data-dir", env.data_dir, "shadow", "compare",
                   "nope", "--ledger", ledger])
    assert rc == 2
    assert "error:" in capsys.readouterr().err

    make_project(env, "p1")
    bad = env.tmp_path / "bad.json"
    bad.write_text("{not json")
    rc = cli.main(["--data-dir", env.data_dir, "shadow", "compare",
                   "p1", "--ledger", str(bad)])
    assert rc == 2
    assert "error:" in capsys.readouterr().err
    assert not os.path.exists(
        os.path.join(env.data_dir, "shadow-compare"))


@pytest.mark.unit
def test_ac_c1_f4_unit_cli_enroll_teamrun_agent(env, capsys):
    """F4 CLI: ``account enroll --teamrun-agent`` persists the mapping
    at enrollment and ``account show``/``account list`` expose it;
    an account enrolled without the flag is unmapped (null)."""
    rc = cli.main(["--data-dir", env.data_dir, "account", "enroll",
                   "--id", "acctA", "--alias", "acctA-alias",
                   "--provider", "prov", "--harness", "har",
                   "--owner", "o", "--teamrun-agent", "devin"])
    assert rc == 0
    capsys.readouterr()
    assert env.conn.execute(
        "SELECT teamrun_agent FROM accounts WHERE account_id='acctA'"
    ).fetchone()["teamrun_agent"] == "devin"

    rc = cli.main(["--data-dir", env.data_dir, "account", "enroll",
                   "--id", "acctB", "--alias", "acctB-alias",
                   "--provider", "prov", "--harness", "har",
                   "--owner", "o"])
    assert rc == 0
    capsys.readouterr()

    rc = cli.main(["--data-dir", env.data_dir, "account", "show",
                   "--id", "acctA"])
    assert rc == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["teamrun_agent"] == "devin"

    rc = cli.main(["--data-dir", env.data_dir, "account", "list"])
    assert rc == 0
    listed = {r["account_id"]: r for r in
              json.loads(capsys.readouterr().out)}
    assert listed["acctA"]["teamrun_agent"] == "devin"
    assert listed["acctB"]["teamrun_agent"] is None


@pytest.mark.integration
def test_ac_c1_cli_compare_writes_deterministic_reports(env, capsys):
    """AC-C1 integration over real sqlite: ``import team-run`` then
    ``shadow compare`` through the actual CLI writes valid
    deterministic JSON + markdown under the data dir, lists
    mismatches first, and leaves the source ledger untouched."""
    make_project(env, "p1")
    # F4: the CLI enroll flag declares the account -> agent mapping the
    # compare resolves for T-done's dispatched account
    rc = cli.main(["--data-dir", env.data_dir, "account", "enroll",
                   "--id", "acctA", "--alias", "acctA-alias",
                   "--provider", "prov", "--harness", "har",
                   "--owner", "o", "--teamrun-agent", "devin"])
    assert rc == 0
    capsys.readouterr()
    tasks = {
        "T-done": _task(status="accepted", attempts=[_attempt()],
                        reviews=[{"attempt": 1, "decision": "accept",
                                  "by": "team_lead",
                                  "ts": "2026-11-29T10:30:00+0200"}]),
        "T-drift": _task(agent="codex", model="gpt-6.1-terra",
                         status="accepted",
                         attempts=[_attempt(agent="codex",
                                            model="gpt-6.1-terra")]),
        "T-extra": _task(agent="opencode", model="m-free",
                         status="accepted",
                         attempts=[_attempt(agent="opencode",
                                            model="m-free")]),
    }
    ledger = _ledger(env.tmp_path, tasks)

    # the import command is unchanged end-to-end through the same CLI
    rc = cli.main(["--data-dir", env.data_dir, "import", "team-run",
                   ledger, "--project", "p1"])
    assert rc == 0
    capsys.readouterr()
    assert env.conn.execute(
        "SELECT COUNT(*) FROM tasks WHERE project_id='p1'"
    ).fetchone()[0] == 3

    _shadow(env, "T-done", model="swe-2-high",
            selector={"mode": "pool", "name": "teamrun:devin"})
    _shadow(env, "T-drift", outcome="wait", wait_reason="pool-empty",
            account_id=None, model="backend-default",
            selector={"mode": "pool", "name": "teamrun:codex"})

    before = open(ledger, "rb").read()
    before_mtime = os.stat(ledger).st_mtime_ns

    argv = ["--data-dir", env.data_dir, "shadow", "compare", "p1",
            "--ledger", ledger]
    rc = cli.main(argv)
    assert rc == 0
    out = json.loads(capsys.readouterr().out)

    jpath = os.path.join(env.data_dir, "shadow-compare", "p1.json")
    mpath = os.path.join(env.data_dir, "shadow-compare", "p1.md")
    assert out["project_id"] == "p1"
    assert out["json_path"] == jpath
    assert out["markdown_path"] == mpath
    assert out["totals"]["matched"] == 1
    assert out["totals"]["mismatched"] == 2
    assert out["mismatches"] == [
        {"task_id": "T-drift",
         "codes": ["would-not-dispatch", "model-mismatch"]},
        {"task_id": "T-extra", "codes": ["no-shadow-decision"]}]

    # valid JSON + markdown on disk; mismatched tasks sort first
    stored = json.loads(open(jpath).read())
    assert stored["report"] == "shadow-compare"
    assert [r["task_id"] for r in stored["tasks"]] == \
        ["T-drift", "T-extra", "T-done"]
    assert stored["totals"] == out["totals"]
    assert stored["mismatches"] == out["mismatches"]
    md = open(mpath).read()
    assert md.startswith("# Shadow compare: p1\n")
    assert md.index("## Mismatches") < md.index("## Matched")
    assert md.index("T-drift") < md.index("T-done")

    # deterministic: a second run prints the same summary and leaves
    # identical report files but for the created_at compare clock
    # (D-168 — each compare stamps its own wall time)
    json_bytes = open(jpath, "rb").read()
    md_bytes = open(mpath, "rb").read()
    rc = cli.main(argv)
    assert rc == 0
    assert json.loads(capsys.readouterr().out) == out
    rerun = json.loads(open(jpath).read())
    assert isinstance(rerun["created_at"], float)
    rerun.pop("created_at")
    first = json.loads(json_bytes)
    first.pop("created_at")
    assert rerun == first
    assert open(mpath, "rb").read() == md_bytes

    # the source ledger is data only
    assert open(ledger, "rb").read() == before
    assert os.stat(ledger).st_mtime_ns == before_mtime
