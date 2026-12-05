"""M21-POOLS tests: AC-C1 through AC-C6 (unit + integration).

All tests run hermetically against temporary data dirs, isolated HOME/PATH,
and fake CLI executables. Real provider CLIs and real auth/credential files
are never invoked or read.
"""

import json
import os
import stat
from pathlib import Path

import pytest

from scopepilot import (accounts, agent_catalog, autopilot, cli, gitops,
                       planner, policy, readiness, scheduler)
from scopepilot.agent_catalog import CatalogError
from scopepilot.db import tx
from scopepilot.errors import Conflict
from scopepilot.policy import SpendRefused
from scopepilot.runners import FakeRunner
from helpers import (attempt_row, exact, make_account, make_project,
                     make_task, pool, push_candidate, task_row)


def _write_exe(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)
    path.chmod(0o755)
    return path


def _setup_isolated_host(tmp_path: Path, monkeypatch, *, bins=(), homes=(),
                         agy_script=None):
    """Isolate HOME and PATH to temp directories so host binaries/homes
    never leak into discovery or readiness checks."""
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    bindir = tmp_path / "bin"
    bindir.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PATH", str(bindir))

    for rel in homes:
        (home / rel).mkdir(parents=True, exist_ok=True)

    for b in bins:
        if b == "agy" and agy_script is not None:
            _write_exe(bindir / "agy", agy_script)
        elif b == "agy":
            _write_exe(
                bindir / "agy",
                "#!/bin/sh\n"
                'if [ "$1" = "models" ]; then\n'
                '  printf "gemini-4-hydrogen-low\\tGemini 4 Low\\n"\n'
                '  printf "gemini-4-hydrogen-medium\\tGemini 4 Med\\n"\n'
                '  printf "gemini-4-hydrogen-high\\tGemini 4 High\\n"\n'
                '  printf "gemini-4-hydrogen-xhigh\\tGemini 4 XHigh\\n"\n'
                '  printf "gemini-4-hydrogen-sonar\\tGemini 4 Sonar\\n"\n'
                "  exit 0\n"
                "fi\n"
                "exit 0\n",
            )
        else:
            _write_exe(bindir / b, "#!/bin/sh\nexit 0\n")
    return home, bindir


def _agy_override_toml(extra_toml: str = "") -> str:
    return (
        "[agents.agy]\n"
        "enabled = true\n"
        'owner_evidence = "test: fake agy mount smoke verified in isolation"\n'
        "[agents.agy.accounts.agy-useris20x]\n"
        "enabled = true\n"
        '[agents.agy.accounts."agy-andrius.daranda"]\n'
        "enabled = true\n"
        '[agents.agy.accounts."agy-studio.bars2"]\n'
        "enabled = true\n"
        "[agents.agy.accounts.agy-sentiqra]\n"
        "enabled = true\n"
        + extra_toml
    )


def _enable_fake_agy_override(data_dir, extra_toml: str = "") -> None:
    (Path(data_dir) / "agents.toml").write_text(
        _agy_override_toml(extra_toml))


# ---------------------------------------------------------------------------
# AC-C1: catalog as data, malformed fail-closed, operator override, spend
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_ac_c1_unit_packaged_catalog_complete():
    """AC-C1: packaged scopepilot/agents.toml loads via importlib.resources
    and carries every agent, account, env override, role, capacity, model tier
    and disabled reason from the spec."""
    cat = agent_catalog.load_packaged_catalog()
    expected_agents = {
        "codex", "devin", "devin-kk", "agy", "local", "go",
        "opencode-free", "numes", "copilot", "mimo-code", "kiro",
        "claude-worker", "claude-writer",
    }
    assert set(cat.agents) == expected_agents

    # Codex accounts + CODEX_HOME overrides
    codex = cat.agents["codex"]
    assert codex.roles == ("lead", "critic")
    assert set(codex.accounts) == {"codex-personal", "codex-work", "codex-vss"}
    assert codex.accounts["codex-work"].env == {"CODEX_HOME": "~/.codex-work"}

    # Devin free vs paid model tiers; devin-kk free only
    devin = cat.agents["devin"]
    assert devin.capacity == 2
    assert devin.fallback_roles == ("lead",)
    assert devin.models["swe-2-1-high"].paid is False
    assert devin.models["swe-2-1-high"].tier == "free"
    for paid_mid in ("swe-2-high-lightning", "glm-5-3-high",
                     "gemini-3-8-flash-high", "gpt-6-luna-medium"):
        assert devin.models[paid_mid].paid is True
        assert devin.models[paid_mid].tier == "paid"
    assert all(not m.paid for m in cat.agents["devin-kk"].models.values())
    for devin_spec in (cat.agents["devin"], cat.agents["devin-kk"]):
        assert devin_spec.argv[1:3] == ("--process-model", "in-process")
    kk = cat.agents["devin-kk"]
    assert kk.binary == "devin"
    assert kk.argv[0] == "devin"
    assert kk.accounts["devin-kk"].env == {
        "XDG_DATA_HOME": "~/.devin-kk/share",
        "XDG_CONFIG_HOME": "~/.devin-kk/config",
        "XDG_CACHE_HOME": "~/.devin-kk/cache",
    }

    # Agy: 5 accounts, gated disabled under D-246 pending P-5 live smoke;
    # aegis20x retains its separate Google eligibility disabled reason.
    agy = cat.agents["agy"]
    assert agy.binary == "agy"
    assert agy.model_list_argv == ("agy", "models")
    assert agy.enabled is False
    assert agy.catalog_disabled is True
    assert "D-246" in (agy.disabled_reason or "")
    assert set(agy.accounts) == {
        "agy-useris20x", "agy-andrius.daranda", "agy-studio.bars2",
        "agy-sentiqra", "agy-aegis20x",
    }
    assert agy.accounts["agy-useris20x"].enabled is False
    assert agy.accounts["agy-useris20x"].catalog_disabled is True
    assert "D-246" in (agy.accounts["agy-useris20x"].disabled_reason or "")
    assert agy.accounts["agy-aegis20x"].enabled is False
    assert "eligibility" in agy.accounts["agy-aegis20x"].disabled_reason.lower()
    assert agy.accounts["agy-studio.bars2"].env == {
        "HOME": "~/.agy-accounts/studio.bars2"}

    # Local, copilot, go, opencode-free, numes
    assert cat.agents["local"].capacity == 1
    assert cat.agents["local"].allowed_tiers == ("C",)
    assert cat.agents["copilot"].capacity == 2
    assert set(cat.agents["copilot"].models) == {"mai-code-2-flash", "auto"}
    assert cat.agents["go"].fallback_roles == ("lead",)
    assert cat.agents["go"].models["gemini-4-argon"].roles == (
        "worker", "critic", "lead")
    assert cat.agents["go"].models["kimi-k2.7-code"].roles == ("worker",)
    assert cat.agents["opencode-free"].teamrun_agent == "opencode"
    assert cat.agents["numes"].allowed_tiers == ("B", "C")

    # Disabled catalog agents
    for disabled_id in ("mimo-code", "kiro", "claude-worker", "claude-writer"):
        assert cat.agents[disabled_id].enabled is False
        assert cat.agents[disabled_id].disabled_reason
    assert cat.agents["claude-writer"].roles == ()
    assert cat.agents["kiro"].binary == "kiro-cli"


@pytest.mark.unit
@pytest.mark.parametrize("bad_toml", [
    "agents = [bad toml",
    "bogus_top = 1\n[agents]\n",
    "[agents.x]\nbinary = 'x'\nargv = ['x']\nroles = ['worker']\n"
    "[agents.x.models.m]\npaid = false\n[agents.x.accounts.a]\n",
    "[agents.x]\nbinary = 'x'\nargv = ['x', '{packet}']\nroles = ['worker']\n"
    "enabled = false\n[agents.x.models.m]\npaid = false\n"
    "[agents.x.accounts.a]\n",
    "[agents.x]\nbinary = 'x'\nargv = ['x', '{packet}']\nroles = ['worker']\n"
    "[agents.x.models.m]\npaid = true\ntier = 'free'\n"
    "[agents.x.accounts.a]\n",
    "[agents.x]\nbinary = 'x'\nargv = ['x', '{packet}']\nroles = ['bogus']\n"
    "[agents.x.models.m]\npaid = false\n[agents.x.accounts.a]\n",
    "[agents.x]\nbinary = 'x'\nargv = ['x', '{packet}']\nroles = ['worker']\n"
    "capacity = true\n[agents.x.models.m]\npaid = false\n"
    "[agents.x.accounts.a]\n",
])
def test_ac_c1_unit_malformed_catalog_fails_closed(tmp_path, bad_toml):
    """AC-C1: malformed packaged or override catalogs fail closed."""
    p = tmp_path / "bad.toml"
    p.write_text(bad_toml)
    with pytest.raises(CatalogError):
        agent_catalog.load_catalog(packaged_path=p)


@pytest.mark.unit
def test_ac_c1_unit_operator_override_rules(tmp_path):
    """AC-C1: <data_dir>/agents.toml may add agents/accounts or disable
    entries, but never enable a catalog-disabled entry without owner_evidence
    or downgrade a paid model to free."""
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    ov = data_dir / "agents.toml"

    # Cannot enable catalog-disabled agent without owner_evidence
    ov.write_text("[agents.kiro]\nenabled = true\n")
    with pytest.raises(CatalogError, match="owner_evidence"):
        agent_catalog.load_catalog(data_dir=data_dir)

    # Cannot enable catalog-disabled account without owner_evidence
    ov.write_text("[agents.agy.accounts.agy-aegis20x]\nenabled = true\n")
    with pytest.raises(CatalogError, match="owner_evidence"):
        agent_catalog.load_catalog(data_dir=data_dir)

    # Cannot downgrade paid model to free
    ov.write_text(
        '[agents.devin.models."swe-2-high-lightning"]\npaid = false\n')
    with pytest.raises(CatalogError, match="paid"):
        agent_catalog.load_catalog(data_dir=data_dir)

    # Valid override: add custom agent + disable devin-kk + enable kiro with
    # owner_evidence
    ov.write_text(
        '[agents.kiro]\nenabled = true\n'
        'owner_evidence = "owner 2026-12-01 D-999 enable kiro"\n'
        '[agents.kiro.accounts.kiro]\nenabled = true\n'
        'owner_evidence = "owner 2026-12-01 D-999 enable kiro"\n'
        '[agents.devin-kk]\nenabled = false\n'
        'disabled_reason = "operator maintenance"\n'
        '[agents.custom]\nbinary = "custom-cli"\n'
        'argv = ["custom-cli", "--file", "{packet_file}"]\n'
        'roles = ["worker"]\n'
        '[agents.custom.models."custom-free"]\npaid = false\n'
        '[agents.custom.accounts.custom-1]\nhome_dir = "~"\n'
    )
    cat = agent_catalog.load_catalog(data_dir=data_dir)
    assert cat.agents["kiro"].enabled is True
    assert cat.agents["kiro"].accounts["kiro"].enabled is True
    assert cat.agents["devin-kk"].enabled is False
    assert cat.agents["devin-kk"].accounts["devin-kk"].disabled_reason == (
        "operator maintenance")
    assert "custom" in cat.agents
    assert "{packet_file}" in cat.agents["custom"].argv[2]


@pytest.mark.integration
def test_ac_c1_integration_paid_models_refused_at_zero_spend_limit(env):
    """AC-C1: paid models are flagged paid=true and refused by spend checks
    and scheduler dispatch when spend_limit_usd=0; free models pass."""
    pol = policy.load_policy(data_dir=env.data_dir)
    assert pol.spend_limit_usd == 0

    # Free catalog models pass at spend_limit_usd=0
    for free_m in ("swe-2-1-high", "gemini-4-hydrogen-xhigh", "qwen3.5:9b",
                   "kimi-k2.7-code", "opencode/big-pickle", "gpt-6.1-terra",
                   "mai-code-2-flash"):
        policy.check_spend(pol, free_m)

    # Paid Devin models fail closed at spend_limit_usd=0
    for paid_m in ("swe-2-high-lightning", "glm-5-3-high",
                   "gemini-3-8-flash-high", "gpt-6-luna-medium"):
        with pytest.raises(SpendRefused):
            policy.check_spend(pol, paid_m, projected_usd=1.0)

    # Shared model name collisions enforce per-agent paid flag
    policy.check_model_spend(pol, "auto", agent_id="copilot")
    with pytest.raises(SpendRefused):
        policy.check_model_spend(pol, "auto", agent_id="kiro",
                                 projected_usd=0.1)
    policy.check_model_spend(pol, "mimo-v2.6-pro", agent_id="go")
    with pytest.raises(SpendRefused):
        policy.check_model_spend(pol, "mimo-v2.6-pro", agent_id="mimo-code",
                                 projected_usd=0.1)

    # End-to-end scheduler spend refusal before reserve
    make_project(env, "p1")
    accounts.enroll(env.conn, account_id="devin", provider="cognition",
                    harness="devin", alias="devin", owner="o", capacity=2,
                    teamrun_agent="devin", now=env.clock.now())
    accounts.verify(env.conn, "devin", assurance="operator-attested",
                    verification_type="discover", now=env.clock.now())
    accounts.grant(env.conn, "devin", "p1", "worker", "fake")
    accounts.add_to_pool(env.conn, "pool:worker", "devin")
    make_task(env, "t-paid",
              selector={**pool("pool:worker"),
                        "model": "swe-2-high-lightning", "est_usd": 1.0})
    out = scheduler.dispatch_pass(
        env.conn, "p1", {"fake": env.runner}, now=env.clock.now(), policy=pol)
    assert out["launched"] == []
    assert out["waiting"] == [("t-paid", "spend-refused")]
    assert env.conn.execute("SELECT COUNT(*) FROM attempts").fetchone()[0] == 0


# ---------------------------------------------------------------------------
# AC-C2: discover enrolls everything usable; _KNOWN_LOCAL removed
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_ac_c2_unit_no_known_local_and_home_existence_only(
        tmp_path, monkeypatch):
    """AC-C2: old _KNOWN_LOCAL table is removed; antigravity uses agy;
    usability checks directory existence only without opening files."""
    assert not hasattr(cli, "_KNOWN_LOCAL")
    home, bindir = _setup_isolated_host(
        tmp_path, monkeypatch, bins=("agy",), homes=(".agy-accounts/studio.bars2",))

    # Even with restrictive 0000 permissions inside home (directory itself
    # exists), existence check succeeds without reading contents.
    secret = home / ".agy-accounts" / "studio.bars2" / "auth.json"
    secret.write_text("SECRET_DO_NOT_READ")
    secret.chmod(0o000)
    try:
        cat = agent_catalog.load_catalog()
        agy = cat.agents["agy"]
        ok_u, r_u = agent_catalog.check_account_usability(
            agy, agy.accounts["agy-studio.bars2"])
        assert (ok_u, r_u) == (True, None)

        ok_m, r_m = agent_catalog.check_account_usability(
            agy, agy.accounts["agy-sentiqra"])
        assert (ok_m, r_m) == (False, "home-not-found")

        ok_b, r_b = agent_catalog.check_account_usability(
            cat.agents["mimo-code"],
            cat.agents["mimo-code"].accounts["mimo"])
        assert (ok_b, r_b) == (False, "binary-not-found")
    finally:
        secret.chmod(0o600)


@pytest.mark.integration
def test_ac_c2_integration_discover_enroll_idempotent_and_pools(
        env, tmp_path, monkeypatch, capsys):
    """AC-C2: `account discover --enroll --project P` enrolls usable accounts
    with launcher, teamrun_agent, role+agent pools and sandbox rw paths;
    reports found/enrolled/disabled/unusable; repeat runs are idempotent."""
    _setup_isolated_host(
        tmp_path, monkeypatch,
        bins=("codex", "devin", "devin-kk", "agy", "opencode", "copilot",
              "kiro-cli"),
        homes=(".codex-personal", ".devin-kk", ".agy-accounts/studio.bars2"),
    )

    # Dry run (no --enroll)
    rc = cli.main(["--data-dir", env.data_dir, "account", "discover"])
    assert rc == 0
    dry = json.loads(capsys.readouterr().out)
    assert dry["enrolled"] == []
    assert {f["account_id"] for f in dry["found"]} == {
        "codex-personal", "devin", "devin-kk",
        "agy-useris20x", "agy-studio.bars2",
        "local", "go", "opencode", "numes", "copilot", "kiro",
    }
    assert any(d["account_id"] == "kiro" for d in dry["disabled"])
    unusable_map = {u["account_id"]: u for u in dry["unusable"]}
    assert unusable_map["codex-work"]["status"] == "unusable(home-not-found)"
    assert unusable_map["mimo"]["status"] == "unusable(binary-not-found)"
    assert env.conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == 0

    # Enroll + project grants
    rc = cli.main(["--data-dir", env.data_dir, "account", "discover",
                   "--enroll", "--project", "p1"])
    assert rc == 0
    res = json.loads(capsys.readouterr().out)
    assert set(res["enrolled"]) == {
        "codex-personal", "devin", "devin-kk",
        "agy-useris20x", "agy-studio.bars2",
        "local", "go", "opencode", "numes", "copilot", "kiro",
    }

    # Verify DB fields, pools, grants, and catalog metadata
    row_agy = env.conn.execute(
        "SELECT * FROM accounts WHERE account_id='agy-studio.bars2'"
    ).fetchone()
    assert row_agy["teamrun_agent"] == "agy"
    assert row_agy["launcher"].startswith("agy ")
    assert "{packet}" in row_agy["launcher"]
    assert row_agy["lifecycle"] == "active"

    meta_agy = accounts.get_catalog_meta(env.conn, "agy-studio.bars2")
    assert meta_agy["sandbox_rw_paths"] == ["~/.agy-accounts/studio.bars2"]
    assert meta_agy["env"] == {"HOME": "~/.agy-accounts/studio.bars2"}

    pools_agy = {
        r[0] for r in env.conn.execute(
            "SELECT pool_name FROM pools WHERE account_id='agy-studio.bars2'")
    }
    assert pools_agy == {"pool:worker", "pool:agy"}

    # go and devin get pm grant for lead fallback without joining primary pool:lead
    pools_go = {
        r[0] for r in env.conn.execute(
            "SELECT pool_name FROM pools WHERE account_id='go'")
    }
    assert pools_go == {"pool:worker", "pool:critic", "pool:go"}
    grants_go = {
        (r["role"], r["backend"]) for r in env.conn.execute(
            "SELECT role, backend FROM account_grants"
            " WHERE account_id='go' AND project_id='p1'")
    }
    assert grants_go == {("worker", "local"), ("critic", "local"), ("pm", "local")}

    # Idempotent second run enrolls nothing new
    rc2 = cli.main(["--data-dir", env.data_dir, "account", "discover",
                    "--enroll", "--project", "p1"])
    assert rc2 == 0
    res2 = json.loads(capsys.readouterr().out)
    assert res2["enrolled"] == []


# ---------------------------------------------------------------------------
# AC-C3: disabled stays disabled; Kiro discover + enable evidence gate
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_ac_c3_unit_enable_refuses_catalog_disabled_without_evidence(
        env, tmp_path, monkeypatch, capsys):
    """AC-C3: catalog-disabled accounts cannot be enabled without
    --owner-evidence TEXT; valid evidence records an event."""
    _setup_isolated_host(tmp_path, monkeypatch, bins=("kiro-cli",))
    assert cli.main(["--data-dir", env.data_dir, "account", "discover",
                     "--enroll", "--project", "p1"]) == 0
    capsys.readouterr()

    with pytest.raises(Conflict, match="owner-evidence"):
        accounts.set_enabled(env.conn, "kiro", True, now=env.clock.now(),
                             data_dir=env.data_dir)
    with pytest.raises(Conflict, match="owner-evidence"):
        accounts.set_enabled(env.conn, "kiro", True, owner_evidence="   ",
                             now=env.clock.now(), data_dir=env.data_dir)

    rc_fail = cli.main(["--data-dir", env.data_dir, "account", "enable",
                        "--id", "kiro"])
    assert rc_fail == 2
    assert "owner-evidence" in capsys.readouterr().err
    assert env.conn.execute(
        "SELECT enabled FROM accounts WHERE account_id='kiro'"
    ).fetchone()["enabled"] == 0

    rc_ok = cli.main(["--data-dir", env.data_dir, "account", "enable",
                      "--id", "kiro", "--owner-evidence",
                      "owner approved kiro 2026-12-01"])
    assert rc_ok == 0
    out = json.loads(capsys.readouterr().out)
    assert out["enabled"] is True
    assert env.conn.execute(
        "SELECT enabled FROM accounts WHERE account_id='kiro'"
    ).fetchone()["enabled"] == 1

    ev = env.conn.execute(
        "SELECT payload FROM events WHERE kind='account.enabled'"
        " ORDER BY event_id DESC LIMIT 1"
    ).fetchone()
    payload = json.loads(ev["payload"])
    assert payload["account_id"] == "kiro"
    assert payload["owner_evidence"] == "owner approved kiro 2026-12-01"


@pytest.mark.unit
@pytest.mark.parametrize("override_toml", [
    "[agents.kiro]\nenabled = false\n"
    "disabled_reason = \"operator stop agent\"\n",
    "[agents.kiro.accounts.kiro]\nenabled = false\n"
    "disabled_reason = \"operator stop account\"\n",
], ids=["agent", "account"])
def test_ac_c3_m21_f3_unit_operator_disable_override_wins_stored_evidence(
        env, tmp_path, monkeypatch, capsys, override_toml):
    """AC-C3/M21-F3: an explicit current operator disable wins over stored
    enable evidence immediately, and even fresh CLI evidence cannot enable the
    account while that evidence-less override remains current."""
    _setup_isolated_host(tmp_path, monkeypatch, bins=("kiro-cli",))
    make_project(env, "p1")
    assert cli.main(["--data-dir", env.data_dir, "account", "discover",
                     "--enroll", "--project", "p1"]) == 0
    capsys.readouterr()
    evidence = "owner approved kiro before the operator stop"
    assert cli.main(["--data-dir", env.data_dir, "account", "enable",
                     "--id", "kiro", "--owner-evidence", evidence]) == 0
    capsys.readouterr()
    assert accounts.select_account(
        env.conn, exact("kiro"), project_id="p1", role="worker",
        backend="local", now=env.clock.now()) == ("kiro", None)

    (Path(env.data_dir) / "agents.toml").write_text(override_toml)

    state = accounts.catalog_enable_state(
        env.conn, "kiro", data_dir=env.data_dir)
    assert state["operator_hard_disabled"] is True
    assert state["stored_owner_evidence"] == evidence
    assert state["current_owner_evidence"] is None
    assert accounts.select_account(
        env.conn, exact("kiro"), project_id="p1", role="worker",
        backend="local", now=env.clock.now()) == (None, "operator-disabled")
    with pytest.raises(Conflict, match="current operator override"):
        accounts.set_enabled(env.conn, "kiro", True, now=env.clock.now(),
                             data_dir=env.data_dir)
    with pytest.raises(Conflict, match="current operator override"):
        accounts.set_enabled(env.conn, "kiro", True,
                             owner_evidence="fresh owner evidence",
                             now=env.clock.now(), data_dir=env.data_dir)


@pytest.mark.unit
def test_ac_c3_m21_f3_unit_current_override_evidence_authorizes_enable(
        env, tmp_path, monkeypatch, capsys):
    """AC-C3/M21-F3: owner evidence in the current effective override may
    authorize `account enable` even when the override keeps the account
    disabled by default; the evidence is recorded in the enable event."""
    _setup_isolated_host(tmp_path, monkeypatch, bins=("kiro-cli",))
    evidence = "owner 2026-12-02 permits manual kiro enable"
    (Path(env.data_dir) / "agents.toml").write_text(
        "[agents.kiro.accounts.kiro]\n"
        "enabled = false\n"
        "disabled_reason = \"operator default off pending owner use\"\n"
        f"owner_evidence = \"{evidence}\"\n")
    make_project(env, "p1")
    assert cli.main(["--data-dir", env.data_dir, "account", "discover",
                     "--enroll", "--project", "p1"]) == 0
    capsys.readouterr()
    assert env.conn.execute(
        "SELECT enabled FROM accounts WHERE account_id='kiro'"
    ).fetchone()["enabled"] == 0

    assert cli.main(["--data-dir", env.data_dir, "account", "enable",
                     "--id", "kiro"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["enabled"] is True
    ev = env.conn.execute(
        "SELECT payload FROM events WHERE kind='account.enabled'"
        " ORDER BY event_id DESC LIMIT 1").fetchone()
    payload = json.loads(ev["payload"])
    assert payload["owner_evidence"] == evidence
    assert payload["catalog_override"] is True

    assert cli.main(["--data-dir", env.data_dir, "account", "discover",
                     "--enroll", "--project", "p1"]) == 0
    capsys.readouterr()
    assert env.conn.execute(
        "SELECT enabled FROM accounts WHERE account_id='kiro'"
    ).fetchone()["enabled"] == 1
    assert accounts.select_account(
        env.conn, exact("kiro"), project_id="p1", role="worker",
        backend="local", now=env.clock.now()) == ("kiro", None)


@pytest.mark.integration
def test_ac_c3_m21_f3_integration_enable_then_operator_disable_never_dispatches(
        env, tmp_path, monkeypatch, capsys):
    """AC-C3/M21-F3 integration: catalog-disabled kiro is enabled with owner
    evidence and survives ordinary rediscovery; a later evidence-less operator
    disable wins on rediscovery, keeps the old evidence only as audit metadata,
    and selection/dispatch never pick the account."""
    _setup_isolated_host(tmp_path, monkeypatch, bins=("kiro-cli",))
    make_project(env, "p1")
    assert cli.main(["--data-dir", env.data_dir, "account", "discover",
                     "--enroll", "--project", "p1"]) == 0
    capsys.readouterr()
    evidence = "owner approved kiro before operator disable"
    assert cli.main(["--data-dir", env.data_dir, "account", "enable",
                     "--id", "kiro", "--owner-evidence", evidence]) == 0
    capsys.readouterr()

    # Ordinary rediscovery without an operator disable preserves the manual
    # owner-evidence enable; this is the initial AC-C3 catalog-disabled case.
    assert cli.main(["--data-dir", env.data_dir, "account", "discover",
                     "--enroll", "--project", "p1"]) == 0
    capsys.readouterr()
    assert env.conn.execute(
        "SELECT enabled FROM accounts WHERE account_id='kiro'"
    ).fetchone()["enabled"] == 1
    assert accounts.select_account(
        env.conn, exact("kiro"), project_id="p1", role="worker",
        backend="local", now=env.clock.now()) == ("kiro", None)

    (Path(env.data_dir) / "agents.toml").write_text(
        "[agents.kiro]\n"
        "enabled = false\n"
        "disabled_reason = \"operator hard stop after owner evidence\"\n")
    assert cli.main(["--data-dir", env.data_dir, "account", "discover",
                     "--enroll", "--project", "p1"]) == 0
    rediscovered = json.loads(capsys.readouterr().out)
    assert {
        "agent": "kiro",
        "account_id": "kiro",
        "reason": "operator hard stop after owner evidence",
    } in rediscovered["disabled"]

    row = env.conn.execute(
        "SELECT enabled FROM accounts WHERE account_id='kiro'").fetchone()
    assert row["enabled"] == 0
    meta = accounts.get_catalog_meta(env.conn, "kiro")
    assert meta["owner_evidence"] == evidence
    assert meta["catalog_disabled"] is True
    assert meta["disabled_reason"] == "operator hard stop after owner evidence"

    assert accounts.select_account(
        env.conn, exact("kiro"), project_id="p1", role="worker",
        backend="local", now=env.clock.now()) == (None, "disabled")
    assert accounts.select_account(
        env.conn, pool("pool:worker"), project_id="p1", role="worker",
        backend="local", now=env.clock.now()) == (None, "pool-empty")

    make_task(env, "t-kiro-f3", selector=pool("pool:worker"), backend="local")
    pol = policy.load_policy(data_dir=env.data_dir)
    d = scheduler.dispatch_pass(
        env.conn, "p1", {"local": env.runner}, now=env.clock.now(), policy=pol)
    assert d["launched"] == []
    assert d["waiting"] == [("t-kiro-f3", "pool-empty")]
    assert env.conn.execute("SELECT COUNT(*) FROM attempts").fetchone()[0] == 0

    for argv in (["account", "enable", "--id", "kiro"],
                 ["account", "enable", "--id", "kiro", "--owner-evidence",
                  "fresh owner evidence"]):
        rc = cli.main(["--data-dir", env.data_dir, *argv])
        assert rc == 2
        assert "current operator override" in capsys.readouterr().err
    assert env.conn.execute(
        "SELECT enabled FROM accounts WHERE account_id='kiro'"
    ).fetchone()["enabled"] == 0


@pytest.mark.integration
def test_ac_c3_integration_kiro_discovered_disabled_never_selected(
        env, tmp_path, monkeypatch, capsys):
    """AC-C3: discover with fake kiro-cli on PATH enrolls kiro with
    enabled=false and reason; selection and dispatch never pick it."""
    _setup_isolated_host(tmp_path, monkeypatch, bins=("kiro-cli",))
    rc = cli.main(["--data-dir", env.data_dir, "account", "discover",
                   "--enroll", "--project", "p1"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["enrolled"] == ["kiro"]
    assert out["disabled"] == [{
        "agent": "kiro",
        "account_id": "kiro",
        "reason": "owner 2026-12-01: temporarily disabled",
    }]

    row = env.conn.execute(
        "SELECT enabled FROM accounts WHERE account_id='kiro'"
    ).fetchone()
    assert row["enabled"] == 0
    meta = accounts.get_catalog_meta(env.conn, "kiro")
    assert meta["catalog_disabled"] is True
    assert "temporarily disabled" in meta["disabled_reason"]

    # Pool selection & exact selection never pick kiro
    assert accounts.select_account(
        env.conn, pool("pool:worker"), project_id="p1", role="worker",
        backend="local", now=env.clock.now()) == (None, "pool-empty")
    assert accounts.select_account(
        env.conn, pool("pool:kiro"), project_id="p1", role="worker",
        backend="local", now=env.clock.now()) == (None, "pool-empty")
    assert accounts.select_account(
        env.conn, exact("kiro"), project_id="p1", role="worker",
        backend="local", now=env.clock.now()) == (None, "disabled")

    make_project(env, "p1")
    make_task(env, "t-kiro", selector=pool("pool:worker"), backend="local")
    pol = policy.load_policy()
    d = scheduler.dispatch_pass(
        env.conn, "p1", {"local": env.runner}, now=env.clock.now(), policy=pol)
    assert d["launched"] == []
    assert d["waiting"] == [("t-kiro", "pool-empty")]


# ---------------------------------------------------------------------------
# AC-C4: agents.pooled readiness check + `account list --catalog`
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_ac_c4_unit_agents_pooled_check(env, tmp_path, monkeypatch):
    """AC-C4: check_agents_pooled fails naming un-enrolled or unpooled usable
    catalog agents, and passes with disabled reasons once all usable ones are
    enrolled and pooled."""
    _setup_isolated_host(tmp_path, monkeypatch, bins=("devin", "kiro-cli"))

    # Not enrolled yet -> fail naming devin; disabled kiro shown
    r1 = readiness.check_agents_pooled(env.conn, env.data_dir)
    assert r1["name"] == "agents.pooled"
    assert r1["status"] == "fail"
    assert "devin" in r1["reason"]
    assert any(d["agent"] == "kiro" for d in r1["disabled"])

    # Enrolled without pools -> fail naming devin (no-pool)
    accounts.enroll(env.conn, account_id="devin", provider="cognition",
                    harness="devin", alias="devin", owner="o",
                    teamrun_agent="devin", now=env.clock.now())
    r2 = readiness.check_agents_pooled(env.conn, env.data_dir)
    assert r2["status"] == "fail"
    assert "devin" in r2["reason"]
    assert r2["usable_unpooled"][0]["reason"] == "no-pool"

    # Added to pool -> pass with disabled reason shown
    accounts.add_to_pool(env.conn, "pool:worker", "devin")
    r3 = readiness.check_agents_pooled(env.conn, env.data_dir)
    assert r3["status"] == "pass"
    assert "kiro" in r3["reason"]
    assert "temporarily disabled" in r3["reason"]


@pytest.mark.integration
def test_ac_c4_integration_readiness_and_account_list_catalog(
        env, tmp_path, monkeypatch, capsys):
    """AC-C4: `account list --catalog` reports every catalog entry with its
    state, and `readiness` runs/persists `agents.pooled`."""
    _setup_isolated_host(
        tmp_path, monkeypatch,
        bins=("devin", "agy", "kiro-cli"),
        homes=(".agy-accounts/aegis20x",),
    )

    # Before discover: list --catalog shows usable-not-enrolled, disabled, unusable
    assert cli.main(["--data-dir", env.data_dir, "account", "list",
                     "--catalog"]) == 0
    entries = {e["account_id"]: e for e in json.loads(capsys.readouterr().out)}
    assert len(entries) == 19
    assert entries["devin"]["state"] == "usable-not-enrolled"
    assert entries["agy-useris20x"]["state"] == "disabled"
    assert "D-246" in entries["agy-useris20x"]["reason"]
    assert entries["kiro"]["state"] == "disabled"
    assert "temporarily disabled" in entries["kiro"]["reason"]
    assert entries["agy-aegis20x"]["state"] == "disabled"
    assert entries["mimo"]["state"] == "disabled"
    assert entries["mimo"]["binary_found"] is False
    assert entries["codex-work"]["state"] == "unusable(binary-not-found)"

    # Readiness before discover records failing agents.pooled
    records_before = readiness.run_readiness(
        env.conn, env.data_dir, now=env.clock.now(),
        include_agents_pooled=True)
    pooled_ev = env.conn.execute(
        "SELECT payload FROM events WHERE kind='readiness.agents_pooled'"
        " ORDER BY event_id DESC LIMIT 1"
    ).fetchone()
    assert pooled_ev is not None
    assert json.loads(pooled_ev["payload"])["status"] == "fail"
    assert records_before[-1]["name"] == "agents.pooled"
    assert records_before[-1]["status"] == "fail"

    # Discover + enroll -> list --catalog + readiness both show pooled/pass
    assert cli.main(["--data-dir", env.data_dir, "account", "discover",
                     "--enroll", "--project", "p1"]) == 0
    capsys.readouterr()

    assert cli.main(["--data-dir", env.data_dir, "account", "list",
                     "--catalog"]) == 0
    after = {e["account_id"]: e for e in json.loads(capsys.readouterr().out)}
    assert after["devin"]["state"] == "enrolled-pooled"
    assert after["agy-useris20x"]["state"] == "disabled"
    assert after["kiro"]["state"] == "disabled"
    assert after["agy-aegis20x"]["state"] == "disabled"

    records_after = readiness.run_readiness(
        env.conn, env.data_dir, now=env.clock.now(),
        include_agents_pooled=True)
    assert records_after[-1]["name"] == "agents.pooled"
    assert records_after[-1]["status"] == "pass"

    prod = readiness.run_production_readiness(
        env.conn, env.data_dir, project_id="p1", now=env.clock.now(),
        include_agents_pooled=True)
    pooled_prod = next(c for c in prod if c["name"] == "agents.pooled")
    assert pooled_prod["status"] == "pass"


# ---------------------------------------------------------------------------
# AC-C5: role routing uses pools, free-first order, Codex quota fallback
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_ac_c5_unit_catalog_policy_routing_and_worker_order(
        env, tmp_path, monkeypatch, capsys):
    """AC-C5: catalog policy routes worker/critic/lead to pool:*; worker
    selects free-first (local, opencode-free, agy, numes, devin, devin-kk, go);
    lead falls back to go/devin ONLY on Codex quota exhaustion."""
    _setup_isolated_host(
        tmp_path, monkeypatch,
        bins=("codex", "devin", "devin-kk", "agy", "opencode", "copilot"),
        homes=(".codex-personal", ".devin-kk"),
    )
    pol = policy.load_policy()
    assert policy.route(pol, "worker") == {"mode": "pool", "name": "pool:worker"}
    assert policy.route(pol, "critic") == {"mode": "pool", "name": "pool:critic"}
    assert policy.route(pol, "lead") == {
        "mode": "pool",
        "name": "pool:lead",
        "fallback": [
            {"mode": "pool", "name": "pool:go"},
            {"mode": "pool", "name": "pool:devin"},
        ],
    }
    assert policy.critic_pool(pol, "A") == "pool:critic"
    assert policy.critic_pool(pol, "B") == "pool:critic"
    assert policy.critic_pool(pol, "C") is None

    _enable_fake_agy_override(env.data_dir)
    assert cli.main(["--data-dir", env.data_dir, "account", "discover",
                     "--enroll", "--project", "p1"]) == 0
    capsys.readouterr()

    # Verify strict free-first progression in pool:worker
    expected_order = [
        "local", "opencode", "agy-useris20x", "numes",
        "devin", "devin-kk", "go", "copilot",
    ]
    for aid in expected_order:
        picked, reason = accounts.select_account(
            env.conn, pool("pool:worker"), project_id="p1",
            role="worker", backend="local", now=env.clock.now())
        assert (picked, reason) == (aid, None)
        accounts.set_enabled(env.conn, aid, False, now=env.clock.now())

    # Tier disallowance: re-enable local; Tier A skips local and numes
    accounts.set_enabled(env.conn, "local", True, now=env.clock.now())
    accounts.set_enabled(env.conn, "numes", True, now=env.clock.now())
    accounts.set_enabled(env.conn, "agy-useris20x", True, now=env.clock.now())
    assert accounts.select_account(
        env.conn, pool("pool:worker"), project_id="p1", role="worker",
        backend="local", tier="C", now=env.clock.now()) == ("local", None)
    assert accounts.select_account(
        env.conn, pool("pool:worker"), project_id="p1", role="worker",
        backend="local", tier="B", now=env.clock.now()) == ("agy-useris20x", None)
    assert accounts.select_account(
        env.conn, pool("pool:worker"), project_id="p1", role="worker",
        backend="local", tier="A", now=env.clock.now()) == ("agy-useris20x", None)

    # Lead fallback: Codex healthy -> codex-personal; non-quota disable -> NO fallback;
    # quota block -> fallback to go, then devin
    accounts.set_enabled(env.conn, "go", True, now=env.clock.now())
    accounts.set_enabled(env.conn, "devin", True, now=env.clock.now())
    lead_route = policy.route(pol, "lead")
    lead_pick = accounts.select_with_fallback(
        env.conn, {"mode": "pool", "name": lead_route["name"]},
        lead_route["fallback"], project_id="p1", role="lead",
        backend="local", now=env.clock.now())
    assert lead_pick["account_id"] == "codex-personal"
    assert lead_pick["fallback"] is None

    # Non-quota block on Codex (disabled) must NOT trigger fallback
    accounts.set_enabled(env.conn, "codex-personal", False, now=env.clock.now())
    no_fb = accounts.select_with_fallback(
        env.conn, {"mode": "pool", "name": lead_route["name"]},
        lead_route["fallback"], project_id="p1", role="lead",
        backend="local", now=env.clock.now())
    assert no_fb["account_id"] is None and no_fb["fallback"] is None

    # Quota block on Codex triggers go first, then devin when go is also cooled
    accounts.set_enabled(env.conn, "codex-personal", True, now=env.clock.now())
    accounts.set_health(env.conn, "codex-personal", "cooldown",
                        cooldown_until=env.clock.now() + 600,
                        now=env.clock.now())
    fb_go = accounts.select_with_fallback(
        env.conn, {"mode": "pool", "name": lead_route["name"]},
        lead_route["fallback"], project_id="p1", role="lead",
        backend="local", now=env.clock.now())
    assert fb_go["account_id"] == "go"
    assert fb_go["fallback"]["chosen"]["name"] == "pool:go"

    accounts.set_health(env.conn, "go", "cooldown",
                        cooldown_until=env.clock.now() + 600,
                        now=env.clock.now())
    fb_devin = accounts.select_with_fallback(
        env.conn, {"mode": "pool", "name": lead_route["name"]},
        lead_route["fallback"], project_id="p1", role="lead",
        backend="local", now=env.clock.now())
    assert fb_devin["account_id"] == "devin"
    assert fb_devin["fallback"]["chosen"]["name"] == "pool:devin"


@pytest.mark.integration
def test_ac_c5_integration_devin_at_capacity_dispatches_agy_and_tier_c_local(
        env, tmp_path, monkeypatch, capsys):
    """AC-C5 integration: with Devin accounts at capacity, a worker task
    dispatches to an agy account via scheduler.dispatch_pass, and a tier C
    task uses local-qwen."""
    _setup_isolated_host(
        tmp_path, monkeypatch,
        bins=("devin", "devin-kk", "agy", "opencode", "codex"),
        homes=(".devin-kk", ".codex-personal"),
    )
    _enable_fake_agy_override(env.data_dir)
    assert cli.main(["--data-dir", env.data_dir, "account", "discover",
                     "--enroll", "--project", "p1"]) == 0
    capsys.readouterr()

    make_project(env, "p1")
    scheduler.ensure_worker_slots(env.conn, 10)
    pol = policy.load_policy()
    runners = {"local": env.runner}

    # 1. Tier C worker task routes to local (qwen3.5:9b)
    make_task(env, "t-tier-c",
              selector={**policy.route(pol, "worker"), "tier": "C"},
              backend="local")
    env.conn.execute("UPDATE tasks SET risk='C' WHERE task_id='t-tier-c'")
    out_c = scheduler.dispatch_pass(
        env.conn, "p1", runners, now=env.clock.now(), policy=pol)
    assert len(out_c["launched"]) == 1
    assert attempt_row(env, out_c["launched"][0])["account_id"] == "local"

    # 2. Occupy Devin (capacity 2) and DevinKK (capacity 1), and disable
    #    opencode/numes/go so agy vs devin capacity is exercised cleanly.
    for aid in ("opencode", "numes", "go"):
        accounts.set_enabled(env.conn, aid, False, now=env.clock.now())
    for i, aid in enumerate(("devin", "devin", "devin-kk")):
        tid = f"t-fill-{i}"
        make_task(env, tid, selector=exact(aid), backend="local")
    fill_out = scheduler.dispatch_pass(
        env.conn, "p1", runners, now=env.clock.now(), policy=pol)
    assert len(fill_out["launched"]) == 3
    assert accounts.eligibility(
        env.conn, "devin", project_id="p1", role="worker",
        backend="local", now=env.clock.now()) == "capacity-full"
    assert accounts.eligibility(
        env.conn, "devin-kk", project_id="p1", role="worker",
        backend="local", now=env.clock.now()) == "capacity-full"

    # Now worker task (tier B) routes via pool:worker to agy-useris20x
    make_task(env, "t-overflow",
              selector={**policy.route(pol, "worker"), "tier": "B"},
              backend="local")
    out_agy = scheduler.dispatch_pass(
        env.conn, "p1", runners, now=env.clock.now(), policy=pol)
    assert len(out_agy["launched"]) == 1
    assert attempt_row(env, out_agy["launched"][0])["account_id"] == (
        "agy-useris20x")

    # 3. Quota-blocked Codex lead falls back to devin via pool:devin
    accounts.set_health(env.conn, "codex-personal", "cooldown",
                        cooldown_until=env.clock.now() + 600,
                        now=env.clock.now())
    # Release one devin slot so devin fallback has capacity, and close t-fill-0
    # so it does not re-dispatch ahead of t-lead.
    scheduler.stop_attempt(env.conn, fill_out["launched"][0],
                           now=env.clock.now(), runner=env.runner)
    env.conn.execute("UPDATE tasks SET status='delivered' WHERE task_id='t-fill-0'")
    make_task(env, "t-lead", selector=policy.route(pol, "lead"),
              role="pm", backend="local")
    out_lead = scheduler.dispatch_pass(
        env.conn, "p1", runners, now=env.clock.now(), policy=pol)
    assert len(out_lead["launched"]) == 1
    lead_att = attempt_row(env, out_lead["launched"][0])
    assert lead_att["task_id"] == "t-lead"
    assert lead_att["account_id"] == "devin"
    fb_ev = env.conn.execute(
        "SELECT payload FROM events WHERE kind='role.fallback'"
        " AND attempt_id=?", (lead_att["attempt_id"],)).fetchone()
    assert fb_ev is not None


# ---------------------------------------------------------------------------
# AC-C6: per-account models, model preflight, changed list, signed-out
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_ac_c6_unit_per_account_model_routing_and_signed_out(
        env, tmp_path, monkeypatch, capsys):
    """AC-C6: tasks asking for a model route only to accounts whose live
    model list contains it; signed-out accounts report unusable(signed-out)."""
    agy_script = (
        "#!/bin/sh\n"
        'if [ "$1" = "models" ]; then\n'
        '  case "$HOME" in\n'
        "    *studio.bars2*)\n"
        '      printf "gemini-4-hydrogen-high\\tHigh\\n"\n'
        "      exit 0 ;;\n"
        "    *sentiqra*)\n"
        '      echo "Authentication required: signed out" >&2\n'
        "      exit 1 ;;\n"
        "    *)\n"
        '      printf "gemini-4-hydrogen-high\\tHigh\\n"\n'
        '      printf "gemini-4-hydrogen-sonar\\tSonar\\n"\n'
        "      exit 0 ;;\n"
        "  esac\n"
        "fi\n"
        "exit 0\n"
    )
    _setup_isolated_host(
        tmp_path, monkeypatch, bins=("agy",),
        homes=(".agy-accounts/studio.bars2", ".agy-accounts/sentiqra"),
        agy_script=agy_script,
    )
    _enable_fake_agy_override(env.data_dir)
    assert cli.main(["--data-dir", env.data_dir, "account", "discover",
                     "--enroll", "--project", "p1"]) == 0
    disc = json.loads(capsys.readouterr().out)
    assert any(
        u["account_id"] == "agy-sentiqra"
        and u["status"] == "unusable(signed-out)"
        for u in disc["unusable"]
    )

    # Sonar only exists on agy-useris20x, not agy-studio.bars2
    assert accounts.eligibility(
        env.conn, "agy-studio.bars2", project_id="p1", role="worker",
        backend="local", model="gemini-4-hydrogen-sonar",
        now=env.clock.now()) == "model-unavailable"
    assert accounts.select_account(
        env.conn, {**pool("pool:agy"), "model": "gemini-4-hydrogen-sonar"},
        project_id="p1", role="worker", backend="local",
        now=env.clock.now()) == ("agy-useris20x", None)

    # If agy-useris20x is disabled, sonar has no eligible provider -> refused
    accounts.set_enabled(env.conn, "agy-useris20x", False, now=env.clock.now())
    assert accounts.select_account(
        env.conn, {**pool("pool:agy"), "model": "gemini-4-hydrogen-sonar"},
        project_id="p1", role="worker", backend="local",
        now=env.clock.now()) == (None, "pool-empty")


@pytest.mark.integration
def test_ac_c6_integration_fake_agy_changed_list_and_preflight_refusal(
        env, tmp_path, monkeypatch, capsys):
    """AC-C6 integration: fake `agy models` prints a changed list across
    discover and readiness; vanished models are marked `unavailable` and
    dispatches asking for them are refused before launch."""
    home, bindir = _setup_isolated_host(
        tmp_path, monkeypatch, bins=("agy",),
        homes=(".agy-accounts/studio.bars2",),
    )
    # Initial fake agy: useris20x has sonar + high; studio.bars2 has high only
    agy_bin = bindir / "agy"
    _write_exe(
        agy_bin,
        "#!/bin/sh\n"
        'if [ "$1" = "models" ]; then\n'
        '  case "$HOME" in\n'
        "    *studio.bars2*)\n"
        '      printf "gemini-4-hydrogen-high\\tHigh\\n"\n'
        "      exit 0 ;;\n"
        "    *)\n"
        '      printf "gemini-4-hydrogen-high\\tHigh\\n"\n'
        '      printf "gemini-4-hydrogen-sonar\\tSonar\\n"\n'
        "      exit 0 ;;\n"
        "  esac\n"
        "fi\n"
        "exit 0\n",
    )

    _enable_fake_agy_override(env.data_dir)
    assert cli.main(["--data-dir", env.data_dir, "account", "discover",
                     "--enroll", "--project", "p1"]) == 0
    capsys.readouterr()

    make_project(env, "p1")
    pol = policy.load_policy()

    # Dispatch sonar -> routes to agy-useris20x
    make_task(env, "t-sonar-1",
              selector={**pool("pool:worker"),
                        "model": "gemini-4-hydrogen-sonar"},
              backend="local")
    out1 = scheduler.dispatch_pass(
        env.conn, "p1", {"local": env.runner}, now=env.clock.now(), policy=pol)
    assert len(out1["launched"]) == 1
    assert attempt_row(env, out1["launched"][0])["account_id"] == (
        "agy-useris20x")

    # Now fake `agy` drops gemini-4-hydrogen-sonar from useris20x too
    _write_exe(
        agy_bin,
        "#!/bin/sh\n"
        'if [ "$1" = "models" ]; then\n'
        '  printf "gemini-4-hydrogen-high\\tHigh\\n"\n'
        "  exit 0\n"
        "fi\n"
        "exit 0\n",
    )

    assert cli.main(["--data-dir", env.data_dir, "readiness"]) == 0
    r_records = json.loads(capsys.readouterr().out)
    u_rec = next(r for r in r_records if r["account_id"] == "agy-useris20x")
    assert u_rec["diagnostics"]["model_preflight"]["status"] == "ok"
    assert "gemini-4-hydrogen-sonar" in (
        u_rec["diagnostics"]["model_preflight"]["unavailable"])

    u_models = accounts.get_account_models(env.conn, "agy-useris20x")
    assert u_models["gemini-4-hydrogen-sonar"]["status"] == "unavailable"
    assert u_models["gemini-4-hydrogen-high"]["status"] == "available"

    # New task asking for the gone model is refused before launch
    make_task(env, "t-sonar-2",
              selector={**pool("pool:worker"),
                        "model": "gemini-4-hydrogen-sonar"},
              backend="local")
    out2 = scheduler.dispatch_pass(
        env.conn, "p1", {"local": env.runner}, now=env.clock.now(), policy=pol)
    assert out2["launched"] == []
    assert out2["waiting"] == [("t-sonar-2", "pool-empty")]

    # Task asking for the still-live model succeeds on agy-studio.bars2
    # (useris20x already holds 1 slot from t-sonar-1)
    make_task(env, "t-high",
              selector={**pool("pool:worker"),
                        "model": "gemini-4-hydrogen-high"},
              backend="local")
    out3 = scheduler.dispatch_pass(
        env.conn, "p1", {"local": env.runner}, now=env.clock.now(), policy=pol)
    assert len(out3["launched"]) == 1
    assert attempt_row(env, out3["launched"][0])["account_id"] == (
        "agy-studio.bars2")

    # Fake `agy` reports useris20x signed out -> readiness marks unusable(signed-out)
    _write_exe(
        agy_bin,
        "#!/bin/sh\n"
        'if [ "$1" = "models" ]; then\n'
        '  echo "Not signed in" >&2\n'
        "  exit 1\n"
        "fi\n"
        "exit 0\n",
    )
    assert cli.main(["--data-dir", env.data_dir, "readiness"]) == 0
    r2 = json.loads(capsys.readouterr().out)
    u_rec2 = next(r for r in r2 if r["account_id"] == "agy-useris20x")
    assert u_rec2["backend_ready"] is False
    assert u_rec2["diagnostics"]["model_preflight"]["status"] == "signed-out"
    assert accounts.eligibility(
        env.conn, "agy-useris20x", project_id="p1", role="worker",
        backend="local", now=env.clock.now()) == "unusable(signed-out)"

    assert cli.main(["--data-dir", env.data_dir, "account", "list",
                     "--catalog"]) == 0
    listed = {e["account_id"]: e for e in json.loads(capsys.readouterr().out)}
    assert listed["agy-useris20x"]["state"] == "unusable(signed-out)"
    assert listed["agy-useris20x"]["models"]["gemini-4-hydrogen-sonar"][
        "status"] == "unavailable"


@pytest.mark.unit
def test_ac_c1_c5_c6_unit_role_model_and_spend_enforcement(
        env, tmp_path, monkeypatch, capsys):
    """AC-C1/C5/C6: go critic role enforces critic-only models, accounts
    spend_limit_usd=0 refuses paid models, and positive limits admit them."""
    _setup_isolated_host(tmp_path, monkeypatch, bins=("devin", "opencode"))
    assert cli.main(["--data-dir", env.data_dir, "account", "discover",
                     "--enroll", "--project", "p1"]) == 0
    capsys.readouterr()

    # go critic role admits gemini-4-argon and refuses worker-only kimi-k2.7-code
    assert accounts.eligibility(
        env.conn, "go", project_id="p1", role="critic", backend="local",
        model="gemini-4-argon", now=env.clock.now()) is None
    assert accounts.eligibility(
        env.conn, "go", project_id="p1", role="critic", backend="local",
        model="kimi-k2.7-code", now=env.clock.now()) == "model-disallowed-for-role"

    # Paid Devin model refused by accounts.select_account when spend_limit_usd=0
    assert accounts.select_account(
        env.conn, {**pool("pool:devin"), "model": "swe-2-high-lightning"},
        project_id="p1", role="worker", backend="local",
        now=env.clock.now(), spend_limit_usd=0.0) == (None, "pool-empty")
    assert accounts.eligibility(
        env.conn, "devin", project_id="p1", role="worker", backend="local",
        model="swe-2-high-lightning", now=env.clock.now(),
        spend_limit_usd=0.0) == "spend-limit-0"

    # Positive spend limit with positive est_usd passes policy check
    pol_path = tmp_path / "paid_policy.toml"
    pol_path.write_text(
        "spend_limit_usd = 10\n"
        "[roles]\nworker = { mode = 'pool', name = 'pool:worker' }\n"
        "[tiers]\nA = 'pool:critic'\nB = 'pool:critic'\nC = 'none'\n"
        "[models]\n'backend-default' = { paid = false }\n"
    )
    pol_paid = policy.load_catalog_policy(pol_path, data_dir=env.data_dir)
    policy.check_spend(pol_paid, "swe-2-high-lightning", projected_usd=2.0)


@pytest.mark.integration
def test_ac_c4_integration_production_gate_readonly_with_agents_pooled(
        env, tmp_path, monkeypatch):
    """AC-C4: run_production_gate(..., include_agents_pooled=True) opens DB
    read-only and fails/passes agents.pooled without writing to the DB."""
    _setup_isolated_host(tmp_path, monkeypatch, bins=("devin",))
    make_project(env, "p1")
    env.conn.close()  # checkpoint WAL for immutable read-only open

    res_fail = readiness.run_production_gate(
        env.data_dir, project_id="p1", now=env.clock.now(),
        include_agents_pooled=True)
    c_fail = next(c for c in res_fail if c["name"] == "agents.pooled")
    assert c_fail["status"] == "fail"
    assert "devin" in c_fail["reason"]

    # Enroll via CLI and collect unclosed in-process CLI connection + checkpoint
    # WAL (simulating clean CLI process exit) before immutable read-only gate.
    import gc
    assert cli.main(["--data-dir", env.data_dir, "account", "discover",
                     "--enroll", "--project", "p1"]) == 0
    gc.collect()
    from scopepilot.db import connect
    c2 = connect(env.data_dir)
    c2.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    c2.close()
    gc.collect()
    res_pass = readiness.run_production_gate(
        env.data_dir, project_id="p1", now=env.clock.now(),
        include_agents_pooled=True)
    c_pass = next(c for c in res_pass if c["name"] == "agents.pooled")
    assert c_pass["status"] == "pass"


@pytest.mark.unit
def test_ac_c5_unit_default_load_policy_and_custom_compatibility(tmp_path):
    """AC-C5 unit: real default policy.load_policy() enables pool:worker/critic/lead
    routing, while explicit custom policies and catalog_pools=False preserve
    compatibility."""
    pol = policy.load_policy()
    assert policy.route(pol, "worker") == {"mode": "pool", "name": "pool:worker"}
    assert policy.route(pol, "critic") == {"mode": "pool", "name": "pool:critic"}
    assert policy.route(pol, "lead") == {
        "mode": "pool",
        "name": "pool:lead",
        "fallback": [
            {"mode": "pool", "name": "pool:go"},
            {"mode": "pool", "name": "pool:devin"},
        ],
    }
    assert policy.route(pol, "pm") == policy.route(pol, "lead")
    assert policy.critic_pool(pol, "A") == "pool:critic"
    assert policy.critic_pool(pol, "B") == "pool:critic"
    assert policy.critic_pool(pol, "C") is None
    assert pol.models["swe-2-1-high"].paid is False
    assert pol.models["gemini-4-hydrogen-xhigh"].paid is False
    assert pol.models["swe-2-high-lightning"].paid is True

    # Explicit custom policy preserves its own routes, tiers and strict [models]
    custom_path = tmp_path / "custom-policy.toml"
    custom_path.write_text(
        "spend_limit_usd = 0\n"
        "[roles]\n"
        "worker = { mode = 'exact', account = 'custom-w' }\n"
        "critic = { mode = 'pool', name = 'custom-critics' }\n"
        "[tiers]\n"
        "A = 'custom-critics-a'\n"
        "B = 'custom-critics'\n"
        "C = 'none'\n"
        "[models]\n"
        "'custom-free' = { paid = false }\n"
    )
    custom = policy.load_policy(custom_path)
    assert policy.route(custom, "worker") == {
        "mode": "exact", "id": "custom-w", "account": "custom-w"}
    assert policy.route(custom, "critic") == {
        "mode": "pool", "name": "custom-critics"}
    assert policy.critic_pool(custom, "A") == "custom-critics-a"
    assert "gemini-4-hydrogen-xhigh" not in custom.models
    with pytest.raises(SpendRefused):
        policy.check_spend(custom, "gemini-4-hydrogen-xhigh")

    # Explicit opt-out and explicit template path preserve legacy routing
    legacy = policy.load_policy(catalog_pools=False)
    assert policy.route(legacy, "worker") == {"mode": "pool", "name": "workers"}
    assert policy.critic_pool(legacy, "A") == "critics-a"
    by_path = policy.load_policy(policy.DEFAULT_POLICY_PATH)
    assert policy.route(by_path, "worker") == {"mode": "pool", "name": "workers"}
    assert policy.critic_pool(by_path, "B") == "critics"


@pytest.mark.integration
def test_ac_c5_integration_default_load_policy_planner_cli_and_autopilot(
        env, tmp_path, monkeypatch, capsys):
    """AC-C5 integration: real zero-arg load_policy() drives normal planner,
    CLI (`run start`), and autopilot (`tick`) dispatch onto pool:worker,
    pool:critic, and pool:lead (with quota fallback to pool:go)."""
    import shutil
    real_git = shutil.which("git")
    assert real_git is not None
    real_deps = {dep: shutil.which(dep)
                 for dep in ("bwrap", "unshare", "slirp4netns")}
    if any(path is None for path in real_deps.values()):
        pytest.skip("worker sandbox dependencies not installed")
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "safe.bareRepository")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "all")
    _home, bindir = _setup_isolated_host(
        tmp_path, monkeypatch,
        bins=("codex", "devin", "agy", "opencode"),
        homes=(".codex-personal",),
    )
    os.symlink(real_git, bindir / "git")
    for dep, real_dep in real_deps.items():
        os.symlink(real_dep, bindir / dep)

    make_project(env, "p1")
    scheduler.ensure_worker_slots(env.conn, 10)
    canon = gitops.init_canonical(os.path.join(env.data_dir, "repos"), "p1")
    seed = str(tmp_path / "seed")
    gitops.git("clone", canon, seed)
    (Path(seed) / "README.md").write_text("seed\n")
    gitops.git("add", "-A", cwd=seed)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", "seed", cwd=seed)
    base_sha = gitops.git("rev-parse", "HEAD", cwd=seed)
    gitops.git("fetch", seed, "HEAD:refs/heads/staging", cwd=canon)

    assert cli.main(["--data-dir", env.data_dir, "account", "discover",
                     "--enroll", "--project", "p1"]) == 0
    capsys.readouterr()
    make_account(env, "arch-1", pools=("architects",),
                 grants=(("p1", "architect", "local"),))

    # 1. Planner with policy=None -> planner.py calls policy_mod.load_policy()
    plan_runner = FakeRunner(str(tmp_path / "plan-runner.json"))
    plan_runner.name = "local"
    plan_packets = {}
    orig_start = plan_runner.start

    def plan_start(packet):
        h = orig_start(packet)
        plan_packets[h] = packet
        return h

    def plan_collect(handle):
        pkt = plan_packets[handle]
        wd = pkt["cwd"]
        rf = pkt["result_file"]
        if rf == "scopepilot-plan.json":
            doc = {
                "schema_version": 1,
                "project_id": "p1",
                "goal_revision": "G1",
                "milestones": [{
                    "milestone_id": "M1",
                    "revision": "M1-r1",
                    "outcome_id": "O1",
                    "journey": "deliver via pools",
                    "deadline": "2026-12-31T23:59:00Z",
                    "tasks": [{
                        "task_id": "T-plan-w",
                        "role": "worker",
                        "backend": "local",
                        "outcome_id": "O1",
                        "base_sha": base_sha,
                        "allowed_paths": ["src/plan_w.py"],
                        "acceptance_criteria": [
                            {"id": "AC-1", "text": "works"}],
                        "deadline": "2026-12-30T23:59:00Z",
                    }],
                }],
            }
        else:
            doc = {
                "schema_version": 1,
                "review_job_id": "R-plan-1",
                "gate": "plan",
                "project_id": "p1",
                "subject_revision": "M1-r1",
                "criteria_revision": "M1-r1",
                "verdict": "PASS",
                "criterion_evidence": {},
                "findings": [],
                "assumptions": [],
            }
        (Path(wd) / rf).write_text(json.dumps(doc))
        gitops.git("add", rf, cwd=wd)
        gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
                   "commit", "-m", f"write {rf}", cwd=wd)
        gitops.git("push", "origin", f"HEAD:{pkt['candidate_ref']}", cwd=wd)
        return {"outcome": "completed", "handle": handle}

    plan_runner.start = plan_start
    plan_runner.collect = plan_collect
    goal_file = tmp_path / "goal.md"
    goal_file.write_text("# Goal\nShip via catalog pools.\n")

    plan_rep = planner.run_plan(
        env.conn, project_id="p1", goal_file=str(goal_file),
        runners={"local": plan_runner}, clock=env.clock,
        data_dir=env.data_dir)
    assert plan_rep["outcome"] == "planned"
    assert plan_rep["eligible"] == ["T-plan-w"]
    assert attempt_row(env, plan_rep["critic_attempt"])["account_id"] == (
        "codex-personal")
    assert json.loads(task_row(env, "T-plan-w")["account_selector"]) == {
        "mode": "pool", "name": "pool:worker"}

    # D-254/D-228: terminal planning doubles carry bound scope evidence;
    # only these simulated scopes are observed empty by the fixture.
    from scopepilot.runners import LocalRunner
    local_state = os.path.join(env.data_dir, "local-runner.json")
    real_runner = LocalRunner(local_state)
    state = real_runner._load()
    plan_attempts = set()
    for handle, pkt in plan_packets.items():
        aid = pkt["attempt_id"]
        plan_attempts.add(aid)
        state["handles"][handle] = {"attempt_id": aid, "status": "exited",
                                   "scope_unit": f"sp-att-{aid}.scope"}
    real_runner._save(state)
    observe_scope = scheduler._observe_scope_state
    fake_attempts = set(plan_attempts)
    def observe_fixture_scope(rec):
        aid = rec.get("attempt_id")
        if aid in plan_attempts:
            return "empty", {}
        if aid in fake_attempts:
            row = FakeRunner(local_state)._load()["handles"].get(f"fake-{aid}", {})
            return ("live" if row.get("status") == "running" else "empty"), {}
        return observe_scope(rec)
    monkeypatch.setattr(scheduler, "_observe_scope_state", observe_fixture_scope)

    # 2. Normal CLI `run start` WITHOUT `--policy` -> calls policy.load_policy(None)
    # T-plan-w has default risk='normal' (tier B): local (tier C only) is skipped,
    # selecting opencode (first eligible tier-B free worker in pool:worker).
    assert cli.main(["--data-dir", env.data_dir, "run", "start",
                     "--project", "p1", "--worker-slots", "10"]) == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert len(cli_out["launched"]) == 1
    att_cli = attempt_row(env, cli_out["launched"][0])
    assert att_cli["task_id"] == "T-plan-w"
    assert att_cli["account_id"] == "opencode"
    scheduler.stop_attempt(env.conn, att_cli["attempt_id"],
                           now=env.clock.now())
    env.conn.execute(
        "UPDATE tasks SET status='delivered' WHERE task_id='T-plan-w'")

    # 2b. Tier C task (tasks.risk='C' only, no 'tier' key in selector) routes to local via normal CLI `run start`
    make_task(env, "t-tier-c-cli",
              selector={"mode": "pool", "name": "pool:worker"},
              backend="local")
    env.conn.execute("UPDATE tasks SET risk='C' WHERE task_id='t-tier-c-cli'")
    assert cli.main(["--data-dir", env.data_dir, "run", "start",
                     "--project", "p1", "--worker-slots", "10"]) == 0
    cli_c = json.loads(capsys.readouterr().out)
    assert len(cli_c["launched"]) == 1
    att_c = attempt_row(env, cli_c["launched"][0])
    assert att_c["task_id"] == "t-tier-c-cli"
    assert att_c["account_id"] == "local"
    scheduler.stop_attempt(env.conn, att_c["attempt_id"], now=env.clock.now())
    env.conn.execute(
        "UPDATE tasks SET status='delivered' WHERE task_id='t-tier-c-cli'")

    # 3. Normal autopilot `tick` WITHOUT `policy=` -> calls policy_mod.load_policy()
    auto_runner = FakeRunner(local_state)
    auto_runner.name = "local"
    fake_start = auto_runner.start
    def scoped_fake_start(packet):
        handle = fake_start(packet)
        aid = packet["attempt_id"]
        fake_attempts.add(aid)
        state = auto_runner._load()
        state["handles"][handle]["scope_unit"] = f"sp-att-{aid}.scope"
        auto_runner._save(state)
        return handle
    auto_runner.start = scoped_fake_start
    make_task(env, "t-auto", selector={"mode": "pool", "name": "pool:worker"},
              backend="local", base_sha=base_sha,
              allowed_paths=["src/auto.py"], criteria=("AC-1",))
    env.conn.execute("UPDATE tasks SET risk='B' WHERE task_id='t-auto'")
    t1 = autopilot.tick(env.conn, "p1", {"local": auto_runner},
                        now=env.clock.now())
    assert len(t1.dispatched["launched"]) == 1
    att_auto = attempt_row(env, t1.dispatched["launched"][0])
    assert att_auto["task_id"] == "t-auto"
    assert att_auto["account_id"] == "opencode"

    # Push worker commit in attempt worktree and mark runner finished
    wd_auto = os.path.join(env.data_dir, "workdirs", att_auto["attempt_id"])
    (Path(wd_auto) / "src").mkdir(parents=True, exist_ok=True)
    (Path(wd_auto) / "src" / "auto.py").write_text("OK = 1\n")
    gitops.git("add", "-A", cwd=wd_auto)
    gitops.git("-c", "user.email=t@t", "-c", "user.name=t",
               "commit", "-m", "auto work", cwd=wd_auto)
    sha_auto = gitops.git("rev-parse", "HEAD", cwd=wd_auto)
    gitops.git("push", "origin",
               f"HEAD:{gitops.attempt_ref(att_auto['attempt_id'])}",
               cwd=wd_auto)
    st = auto_runner._load()
    st["handles"][att_auto["external_handle"]].update(
        status="finished",
        output=json.dumps({
            "schema_version": 1,
            "project_id": "p1",
            "task_id": "t-auto",
            "task_revision": "t-auto-r1",
            "attempt_id": att_auto["attempt_id"],
            "candidate_sha": sha_auto,
            "changed_files": [{"path": "src/auto.py", "change": "modified"}],
            "ac_map": [{"criterion_id": "AC-1", "code": ["src/auto.py"],
                        "tests": ["tests/test_auto.py"]}],
            "checks": [],
            "risks": [],
        }),
    )
    auto_runner._save(st)

    t2 = autopilot.tick(env.conn, "p1", {"local": auto_runner},
                        now=env.clock.now())
    critic_id = f"critic-t-auto-r1-{att_auto['attempt_id']}"
    assert t2.critics_queued == [critic_id]
    assert json.loads(task_row(env, critic_id)["account_selector"]) == {
        "mode": "pool", "name": "pool:critic"}
    assert len(t2.dispatched["launched"]) == 1
    catt = attempt_row(env, t2.dispatched["launched"][0])
    assert catt["task_id"] == critic_id
    assert catt["account_id"] == "codex-personal"
    scheduler.stop_attempt(env.conn, catt["attempt_id"], now=env.clock.now(), runner=auto_runner)
    env.conn.execute(
        "UPDATE tasks SET status='delivered' WHERE task_id=?", (critic_id,))

    # 4. Normal CLI `run start` WITHOUT `--policy` triggers quota-only lead fallback
    import time
    accounts.set_health(env.conn, "codex-personal", "cooldown",
                        cooldown_until=time.time() + 3600,
                        now=time.time())
    make_task(env, "t-lead-cli",
              selector=policy.route(policy.load_policy(), "lead"),
              role="pm", backend="local")
    assert cli.main(["--data-dir", env.data_dir, "run", "start",
                     "--project", "p1", "--worker-slots", "10"]) == 0
    cli_lead = json.loads(capsys.readouterr().out)
    assert len(cli_lead["launched"]) == 1
    lead_att = attempt_row(env, cli_lead["launched"][0])
    assert lead_att["task_id"] == "t-lead-cli"
    assert lead_att["account_id"] == "go"
    assert env.conn.execute(
        "SELECT 1 FROM events WHERE kind='role.fallback' AND attempt_id=?",
        (lead_att["attempt_id"],)).fetchone() is not None


@pytest.mark.integration
def test_ac_c6_integration_scheduler_reserve_model_routing_and_audit(
        env, tmp_path, monkeypatch, capsys):
    """AC-C6 audit: actual scheduler.dispatch_pass(..., policy=None) enforces
    per-account live models, signed-out state, task risk-tier forwarding, and
    policy-routed models before account selection."""
    _setup_isolated_host(
        tmp_path, monkeypatch,
        bins=("agy", "opencode"),
        homes=(".agy-accounts/studio.bars2", ".agy-accounts/sentiqra"),
        agy_script=(
            "#!/bin/sh\n"
            'if [ "$1" = "models" ]; then\n'
            '  case "$HOME" in\n'
            "    *studio.bars2*)\n"
            '      printf "gemini-4-hydrogen-high\\tHigh\\n"\n'
            "      exit 0 ;;\n"
            "    *sentiqra*)\n"
            '      echo "Not logged in" >&2\n'
            "      exit 1 ;;\n"
            "    *)\n"
            '      printf "gemini-4-hydrogen-high\\tHigh\\n"\n'
            '      printf "gemini-4-hydrogen-sonar\\tSonar\\n"\n'
            "      exit 0 ;;\n"
            "  esac\n"
            "fi\n"
            "exit 0\n"
        ),
    )
    _enable_fake_agy_override(env.data_dir)
    assert cli.main(["--data-dir", env.data_dir, "account", "discover",
                     "--enroll", "--project", "p1"]) == 0
    capsys.readouterr()

    make_project(env, "p1")
    scheduler.ensure_worker_slots(env.conn, 10)
    # Signed-out agy-sentiqra was refused enrollment during discover
    assert env.conn.execute(
        "SELECT 1 FROM accounts WHERE account_id='agy-sentiqra'"
    ).fetchone() is None

    # 1. Actual scheduler dispatch_pass(policy=None) uses default load_policy()
    #    and routes sonar only to agy-useris20x (not studio.bars2 or local)
    make_task(env, "t-sonar",
              selector={"mode": "pool", "name": "pool:worker",
                        "model": "gemini-4-hydrogen-sonar"},
              backend="local")
    out = scheduler.dispatch_pass(
        env.conn, "p1", {"local": env.runner}, now=env.clock.now())
    assert len(out["launched"]) == 1
    assert attempt_row(env, out["launched"][0])["account_id"] == (
        "agy-useris20x")

    # 2. Task risk='A' without 'tier' in selector forwards tier='A' via
    #    scheduler.reserve(), skipping local (C-only) and numes (B/C)
    make_task(env, "t-risk-a",
              selector={"mode": "pool", "name": "pool:worker"},
              backend="local")
    env.conn.execute("UPDATE tasks SET risk='A' WHERE task_id='t-risk-a'")
    out_a = scheduler.dispatch_pass(
        env.conn, "p1", {"local": env.runner}, now=env.clock.now())
    assert len(out_a["launched"]) == 1
    assert attempt_row(env, out_a["launched"][0])["account_id"] == "opencode"

    # 3. Policy-routed model on roles.worker is resolved before account
    #    selection so studio.bars2 (which lacks sonar) is skipped and
    #    agy-useris20x is chosen after freeing its slot
    scheduler.stop_attempt(env.conn, out["launched"][0],
                           now=env.clock.now(), runner=env.runner)
    env.conn.execute(
        "UPDATE tasks SET status='delivered' WHERE task_id='t-sonar'")
    pol_sonar = tmp_path / "sonar-policy.toml"
    pol_sonar.write_text(
        "spend_limit_usd = 0\n"
        "[roles]\n"
        "worker = { mode = 'pool', name = 'pool:worker', model = 'gemini-4-hydrogen-sonar' }\n"
        "critic = { mode = 'pool', name = 'pool:critic' }\n"
        "[tiers]\nA = 'pool:critic'\nB = 'pool:critic'\nC = 'none'\n"
        "[models]\n"
        "'gemini-4-hydrogen-sonar' = { paid = false }\n"
        "'backend-default' = { paid = false }\n"
    )
    make_task(env, "t-policy-sonar",
              selector={"mode": "pool", "name": "pool:worker"},
              backend="local")
    out_ps = scheduler.dispatch_pass(
        env.conn, "p1", {"local": env.runner}, now=env.clock.now(),
        policy=policy.load_policy(pol_sonar))
    assert len(out_ps["launched"]) == 1
    assert attempt_row(env, out_ps["launched"][0])["account_id"] == (
        "agy-useris20x")


@pytest.mark.unit
def test_ac_c5_unit_legacy_critics_pool_alias(env):
    """D-229: legacy 'critics' pool entries remain selectable and fail over
    under 'pool:critic' (and vice versa) without weakening existing fixtures."""
    make_project(env, "p1")
    make_account(env, "crit-legacy", pools=("critics",),
                 grants=(("p1", "critic", "fake"),))
    make_account(env, "crit-new", pools=("pool:critic",),
                 grants=(("p1", "critic", "fake"),))

    # Default policy routes critic tiers A/B to pool:critic and finds legacy members.
    pol = policy.load_policy()
    assert policy.critic_pool(pol, "B") == "pool:critic"
    assert accounts.select_account(
        env.conn, {"mode": "pool", "name": "pool:critic"},
        project_id="p1", role="critic", backend="fake",
        now=env.clock.now()) == ("crit-legacy", None)
    assert accounts.next_pool_member(
        env.conn, {"mode": "pool", "name": "pool:critic"}, "crit-legacy",
        project_id="p1", role="critic", backend="fake",
        tried_accounts={"crit-legacy"}, now=env.clock.now()) == "crit-new"

    # Reverse direction: legacy 'critics' selector also sees 'pool:critic' accounts.
    assert accounts.next_pool_member(
        env.conn, {"mode": "pool", "name": "critics"}, "crit-legacy",
        project_id="p1", role="critic", backend="fake",
        tried_accounts={"crit-legacy"}, now=env.clock.now()) == "crit-new"


@pytest.mark.unit
def test_ac_c6_unknown_unit_live_model_recorded_paid_and_refused(
        env, tmp_path, monkeypatch, capsys):
    """AC-C6-unknown (D-229) unit: an uncatalogued live model from `agy models`
    is recorded as tier='unknown', paid=1 and refused at zero spend across
    account selection, default policy, and custom policy paths while preserving
    safe per-account status for valid catalog models."""
    _setup_isolated_host(
        tmp_path, monkeypatch, bins=("agy",),
        agy_script=(
            "#!/bin/sh\n"
            'if [ "$1" = "models" ]; then\n'
            '  printf "gemini-4-hydrogen-high\\tHigh\\n"\n'
            '  printf "mystery-live-model\\tMystery\\n"\n'
            "  exit 0\n"
            "fi\n"
            "exit 0\n"
        ),
    )
    _enable_fake_agy_override(env.data_dir)
    assert cli.main(["--data-dir", env.data_dir, "account", "discover",
                     "--enroll", "--project", "p1"]) == 0
    capsys.readouterr()

    models = accounts.get_account_models(env.conn, "agy-useris20x")
    assert models["gemini-4-hydrogen-high"]["tier"] == "free"
    assert models["gemini-4-hydrogen-high"]["paid"] is False
    assert models["gemini-4-hydrogen-high"]["status"] == "available"
    assert models["mystery-live-model"]["tier"] == "unknown"
    assert models["mystery-live-model"]["paid"] is True
    assert models["mystery-live-model"]["status"] == "available"
    assert models["mystery-live-model"]["source"] == "live"

    # Safe per-account status and catalog free models remain usable.
    assert accounts.eligibility(
        env.conn, "agy-useris20x", project_id="p1", role="worker",
        backend="local", model="gemini-4-hydrogen-high",
        now=env.clock.now(), spend_limit_usd=0.0) is None
    assert cli.main(["--data-dir", env.data_dir, "account", "list",
                     "--catalog"]) == 0
    listed = {e["account_id"]: e for e in json.loads(capsys.readouterr().out)}
    assert listed["agy-useris20x"]["state"] == "enrolled-pooled"
    assert listed["agy-useris20x"]["models"]["mystery-live-model"] == {
        "tier": "unknown", "paid": True, "status": "available"}

    # Selection fails closed at zero spend (explicit 0.0 and omitted limit).
    for limit_kw in ({"spend_limit_usd": 0.0}, {}):
        assert accounts.eligibility(
            env.conn, "agy-useris20x", project_id="p1", role="worker",
            backend="local", model="mystery-live-model",
            now=env.clock.now(), **limit_kw) == "spend-limit-0"
        assert accounts.select_account(
            env.conn, pool("pool:worker"), project_id="p1", role="worker",
            backend="local", model="mystery-live-model",
            now=env.clock.now(), **limit_kw) == (None, "pool-empty")
        assert accounts.select_account(
            env.conn, exact("agy-useris20x"), project_id="p1", role="worker",
            backend="local", model="mystery-live-model",
            now=env.clock.now(), **limit_kw) == (None, "spend-limit-0")

    # Policy spend gates fail closed for default and custom policies.
    default_pol = policy.load_policy(data_dir=env.data_dir)
    with pytest.raises(SpendRefused):
        policy.check_spend(default_pol, "mystery-live-model")
    with pytest.raises(SpendRefused):
        policy.check_model_spend(default_pol, "mystery-live-model",
                                 agent_id="agy", data_dir=env.data_dir)

    custom_missing = tmp_path / "custom-missing.toml"
    custom_missing.write_text(
        "spend_limit_usd = 0\n"
        "[roles]\nworker = { mode = 'pool', name = 'pool:worker' }\n"
        "[tiers]\nA = 'pool:critic'\nB = 'pool:critic'\nC = 'none'\n"
        "[models]\n'backend-default' = { paid = false }\n"
    )
    pol_missing = policy.load_policy(custom_missing)
    with pytest.raises(SpendRefused):
        policy.check_spend(pol_missing, "mystery-live-model")
    with pytest.raises(SpendRefused):
        policy.check_model_spend(pol_missing, "mystery-live-model",
                                 agent_id="agy", data_dir=env.data_dir)

    # Even if a custom policy claims mystery-live-model is free, per-agent
    # catalog check refuses it because it is uncatalogued.
    custom_claim = tmp_path / "custom-claim.toml"
    custom_claim.write_text(
        "spend_limit_usd = 0\n"
        "[roles]\nworker = { mode = 'pool', name = 'pool:worker' }\n"
        "[tiers]\nA = 'pool:critic'\nB = 'pool:critic'\nC = 'none'\n"
        "[models]\n'backend-default' = { paid = false }\n"
        "'mystery-live-model' = { paid = false }\n"
    )
    pol_claim = policy.load_policy(custom_claim)
    with pytest.raises(SpendRefused):
        policy.check_model_spend(pol_claim, "mystery-live-model",
                                 agent_id="agy", data_dir=env.data_dir)
    pol_claim_cat = policy.load_catalog_policy(custom_claim,
                                               data_dir=env.data_dir)
    with pytest.raises(SpendRefused):
        policy.check_model_spend(pol_claim_cat, "mystery-live-model",
                                 agent_id="agy", data_dir=env.data_dir)


@pytest.mark.integration
def test_ac_c6_unknown_integration_fail_closed_custom_policy_and_owner_catalog(
        env, tmp_path, monkeypatch, capsys):
    """AC-C6-unknown (D-229) integration: readiness & dispatch fail closed for
    uncatalogued live models across default and custom policy paths at zero
    spend, keep safe per-account status, and admit only after explicit owner
    catalog enrollment in <data_dir>/agents.toml."""
    home, bindir = _setup_isolated_host(
        tmp_path, monkeypatch, bins=("agy",),
        homes=(".agy-accounts/studio.bars2",),
        agy_script=(
            "#!/bin/sh\n"
            'if [ "$1" = "models" ]; then\n'
            '  case "$HOME" in\n'
            "    *studio.bars2*)\n"
            '      printf "gemini-4-hydrogen-high\\tHigh\\n"\n'
            "      exit 0 ;;\n"
            "    *)\n"
            '      printf "gemini-4-hydrogen-high\\tHigh\\n"\n'
            '      printf "mystery-live-model\\tMystery\\n"\n'
            "      exit 0 ;;\n"
            "  esac\n"
            "fi\n"
            "exit 0\n"
        ),
    )
    _enable_fake_agy_override(env.data_dir)
    assert cli.main(["--data-dir", env.data_dir, "account", "discover",
                     "--enroll", "--project", "p1"]) == 0
    capsys.readouterr()
    assert cli.main(["--data-dir", env.data_dir, "readiness"]) == 0
    r_records = json.loads(capsys.readouterr().out)
    u_rec = next(r for r in r_records if r["account_id"] == "agy-useris20x")
    assert u_rec["backend_ready"] is True
    assert u_rec["diagnostics"]["model_preflight"]["unknown"] == [
        "mystery-live-model"]

    row_m = accounts.get_account_models(
        env.conn, "agy-useris20x")["mystery-live-model"]
    assert row_m["tier"] == "unknown" and row_m["paid"] is True
    assert row_m["status"] == "available"

    make_project(env, "p1")
    scheduler.ensure_worker_slots(env.conn, 6)

    # 1. Default policy refuses uncatalogued model before reserve/launch.
    make_task(env, "t-unk-default",
              selector={**pool("pool:worker"), "model": "mystery-live-model"},
              backend="local")
    out_def = scheduler.dispatch_pass(
        env.conn, "p1", {"local": env.runner}, now=env.clock.now())
    assert out_def["launched"] == []
    assert out_def["waiting"] == [("t-unk-default", "spend-refused")]

    # 2. Custom policy path omitting the model fails closed at spend gate.
    custom_omit = tmp_path / "pol-omit.toml"
    custom_omit.write_text(
        "spend_limit_usd = 0\n"
        "[roles]\n"
        "worker = { mode = 'pool', name = 'pool:worker' }\n"
        "critic = { mode = 'pool', name = 'critics' }\n"
        "[tiers]\nA = 'critics'\nB = 'critics'\nC = 'none'\n"
        "[models]\n"
        "'backend-default' = { paid = false }\n"
        "'gemini-4-hydrogen-high' = { paid = false }\n"
    )
    out_omit = scheduler.dispatch_pass(
        env.conn, "p1", {"local": env.runner}, now=env.clock.now(),
        policy=policy.load_policy(custom_omit))
    assert out_omit["launched"] == []
    assert out_omit["waiting"] == [("t-unk-default", "spend-refused")]

    # 3. Custom policy path claiming the model is free (at spend_limit_usd=0)
    #    still fails closed at account selection because account_models has paid=1.
    custom_claim = tmp_path / "pol-claim.toml"
    custom_claim.write_text(
        "spend_limit_usd = 0\n"
        "[roles]\n"
        "worker = { mode = 'pool', name = 'pool:worker', model = 'mystery-live-model', est_usd = 0 }\n"
        "critic = { mode = 'pool', name = 'critics' }\n"
        "[tiers]\nA = 'critics'\nB = 'critics'\nC = 'none'\n"
        "[models]\n"
        "'backend-default' = { paid = false }\n"
        "'mystery-live-model' = { paid = false }\n"
    )
    make_task(env, "t-unk-routed",
              selector=pool("pool:worker"), backend="local")
    make_task(env, "t-unk-exact",
              selector={**exact("agy-useris20x"),
                        "model": "mystery-live-model"},
              backend="local")
    out_claim = scheduler.dispatch_pass(
        env.conn, "p1", {"local": env.runner}, now=env.clock.now(),
        policy=policy.load_policy(custom_claim))
    assert out_claim["launched"] == []
    assert dict(out_claim["waiting"]) == {
        "t-unk-default": "pool-empty",
        "t-unk-routed": "pool-empty",
        "t-unk-exact": "spend-limit-0",
    }
    assert env.conn.execute("SELECT COUNT(*) FROM attempts").fetchone()[0] == 0
    assert env.runner._load()["handles"] == {}

    # 3b. Custom policy with positive spend_limit_usd=10 still refuses an
    #     uncatalogued model not listed in [models], even with catalog_pools=True.
    custom_pos = tmp_path / "pol-pos.toml"
    custom_pos.write_text(
        "spend_limit_usd = 10\n"
        "[roles]\n"
        "worker = { mode = 'pool', name = 'pool:worker' }\n"
        "critic = { mode = 'pool', name = 'critics' }\n"
        "[tiers]\nA = 'critics'\nB = 'critics'\nC = 'none'\n"
        "[models]\n'backend-default' = { paid = false }\n"
    )
    for tid in ("t-unk-routed", "t-unk-exact"):
        env.conn.execute("UPDATE tasks SET status='closed' WHERE task_id=?", (tid,))
    out_pos = scheduler.dispatch_pass(
        env.conn, "p1", {"local": env.runner}, now=env.clock.now(),
        policy=policy.load_catalog_policy(custom_pos, data_dir=env.data_dir))
    assert out_pos["launched"] == []
    assert out_pos["waiting"] == [("t-unk-default", "spend-refused")]

    # 4. Per-account status remains healthy for catalog free models.
    make_task(env, "t-free-ok",
              selector={**pool("pool:worker"),
                        "model": "gemini-4-hydrogen-high"},
              backend="local")
    out_free = scheduler.dispatch_pass(
        env.conn, "p1", {"local": env.runner}, now=env.clock.now(),
        policy=policy.load_policy(custom_omit))
    # t-unk-default waits; t-free-ok dispatches to useris20x or studio.bars2
    assert len(out_free["launched"]) == 1
    free_att = attempt_row(env, out_free["launched"][0])
    assert free_att["task_id"] == "t-free-ok"
    scheduler.stop_attempt(env.conn, free_att["attempt_id"],
                           now=env.clock.now(), runner=env.runner)
    env.conn.execute("UPDATE tasks SET status='delivered' WHERE task_id='t-free-ok'")

    # 5. Explicit owner catalog model in <data_dir>/agents.toml promotes the
    #    model to free and allows dispatch ONLY to the account offering it live.
    _enable_fake_agy_override(
        env.data_dir,
        '[agents.agy.models."mystery-live-model"]\n'
        'tier = "free"\n'
        "paid = false\n",
    )
    assert cli.main(["--data-dir", env.data_dir, "readiness"]) == 0
    capsys.readouterr()
    promoted = accounts.get_account_models(
        env.conn, "agy-useris20x")["mystery-live-model"]
    assert promoted["tier"] == "free" and promoted["paid"] is False
    assert promoted["status"] == "available"

    out_owner = scheduler.dispatch_pass(
        env.conn, "p1", {"local": env.runner}, now=env.clock.now(),
        policy=policy.load_policy(data_dir=env.data_dir))
    assert len(out_owner["launched"]) == 1
    owner_att = attempt_row(env, out_owner["launched"][0])
    assert owner_att["task_id"] == "t-unk-default"
    assert owner_att["account_id"] == "agy-useris20x"

    # 6. Removing the owner catalog entry reverts the live model back to
    #    tier='unknown', paid=1 and fails closed again.
    scheduler.stop_attempt(env.conn, owner_att["attempt_id"],
                           now=env.clock.now(), runner=env.runner)
    env.conn.execute(
        "UPDATE tasks SET status='delivered' WHERE task_id='t-unk-default'")
    _enable_fake_agy_override(env.data_dir)
    assert cli.main(["--data-dir", env.data_dir, "account", "discover",
                     "--enroll", "--project", "p1"]) == 0
    capsys.readouterr()
    reverted = accounts.get_account_models(
        env.conn, "agy-useris20x")["mystery-live-model"]
    assert reverted["tier"] == "unknown" and reverted["paid"] is True
    make_task(env, "t-unk-after-remove",
              selector={**pool("pool:worker"), "model": "mystery-live-model"},
              backend="local")
    out_rev = scheduler.dispatch_pass(
        env.conn, "p1", {"local": env.runner}, now=env.clock.now(),
        policy=policy.load_policy(data_dir=env.data_dir))
    assert out_rev["launched"] == []
    assert out_rev["waiting"] == [("t-unk-after-remove", "spend-refused")]


@pytest.mark.unit
def test_m21_sandbox_r2_a1_unit_agy_gated_behind_c3_without_reading_creds(
        env, tmp_path, monkeypatch, capsys):
    """M21-SANDBOX-R2-A1 (D-246) unit: catalog agy accounts start gated
    disabled under AC-C3 until sandboxed live startup smoke (P-5) provides
    owner evidence; discovery never executes agy models or reads auth files,
    readiness passes showing disabled reason, and enable requires evidence."""
    probe_marker = tmp_path / "agy-probed"
    home, bindir = _setup_isolated_host(
        tmp_path, monkeypatch, bins=("agy",),
        homes=(".agy-accounts/andrius.daranda", ".agy-accounts/aegis20x"),
        agy_script=(
            "#!/bin/sh\n"
            f"touch {probe_marker}\n"
            "exit 1\n"
        ),
    )
    secret = home / ".agy-accounts" / "andrius.daranda" / "auth.json"
    secret.write_text("SECRET_DO_NOT_READ")
    secret.chmod(0o000)
    try:
        assert cli.main(["--data-dir", env.data_dir, "account", "discover",
                         "--enroll", "--project", "p1"]) == 0
        disc = json.loads(capsys.readouterr().out)
        assert not probe_marker.exists()
        disabled_ids = {d["account_id"]: d["reason"] for d in disc["disabled"]}
        for aid in ("agy-useris20x", "agy-andrius.daranda"):
            assert aid in disabled_ids
            assert "D-246" in disabled_ids[aid]
            row = env.conn.execute(
                "SELECT enabled FROM accounts WHERE account_id=?", (aid,)
            ).fetchone()
            assert row["enabled"] == 0
            meta = accounts.get_catalog_meta(env.conn, aid)
            assert meta["catalog_disabled"] is True

        pooled = readiness.check_agents_pooled(env.conn, env.data_dir)
        assert pooled["status"] == "pass"
        assert any(d["account_id"] == "agy-useris20x"
                   for d in pooled["disabled"])

        rc_refuse = cli.main(["--data-dir", env.data_dir, "account", "enable",
                              "--id", "agy-useris20x"])
        assert rc_refuse == 2
        assert "owner-evidence" in capsys.readouterr().err

        rc_allow = cli.main([
            "--data-dir", env.data_dir, "account", "enable",
            "--id", "agy-useris20x", "--owner-evidence",
            "D-246 P-5 sandboxed live smoke ok"])
        assert rc_allow == 0
        assert json.loads(capsys.readouterr().out)["enabled"] is True

        # Enabling [agents.agy] in override keeps agy-aegis20x eligibility-disabled.
        _enable_fake_agy_override(env.data_dir)
        cat = agent_catalog.load_catalog(data_dir=env.data_dir)
        assert cat.agents["agy"].accounts["agy-useris20x"].enabled is True
        assert cat.agents["agy"].accounts["agy-aegis20x"].enabled is False
        assert "eligibility" in (
            cat.agents["agy"].accounts["agy-aegis20x"].disabled_reason.lower())
    finally:
        secret.chmod(0o600)


@pytest.mark.integration
def test_m21_sandbox_r2_a1_integration_gated_agy_never_selected_until_enabled(
        env, tmp_path, monkeypatch, capsys):
    """M21-SANDBOX-R2-A1 (D-246) integration: discovered catalog agy accounts
    are never selected or dispatched while gated disabled, and only become
    selectable after explicit AC-C3 owner-evidence enable."""
    _setup_isolated_host(
        tmp_path, monkeypatch, bins=("agy",),
        homes=(".agy-accounts/andrius.daranda",),
    )
    make_project(env, "p1")
    scheduler.ensure_worker_slots(env.conn, 2)
    assert cli.main(["--data-dir", env.data_dir, "account", "discover",
                     "--enroll", "--project", "p1"]) == 0
    capsys.readouterr()

    make_task(env, "t-agy-gated", selector=pool("pool:worker"), backend="local")
    pol = policy.load_policy(data_dir=env.data_dir)
    d1 = scheduler.dispatch_pass(
        env.conn, "p1", {"local": env.runner}, now=env.clock.now(), policy=pol)
    assert d1["launched"] == []
    assert d1["waiting"] == [("t-agy-gated", "pool-empty")]
    assert accounts.select_account(
        env.conn, exact("agy-useris20x"), project_id="p1", role="worker",
        backend="local", now=env.clock.now()) == (None, "disabled")

    assert cli.main([
        "--data-dir", env.data_dir, "account", "enable",
        "--id", "agy-andrius.daranda", "--owner-evidence",
        "P-5 sandboxed agy smoke passed"]) == 0
    capsys.readouterr()
    d2 = scheduler.dispatch_pass(
        env.conn, "p1", {"local": env.runner}, now=env.clock.now(), policy=pol)
    assert len(d2["launched"]) == 1
    assert attempt_row(env, d2["launched"][0])["account_id"] == (
        "agy-andrius.daranda")
