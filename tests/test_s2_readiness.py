"""S2 readiness: pinned adapter/AO probes, per-account records, optional
acpx canary, durable events evidence (AC-3, AC-5)."""

import json
import os
import shutil

import pytest

from scopepilot import accounts, cli, readiness
from scopepilot.clock import FakeClock
from scopepilot.db import connect, migrate
from scopepilot.errors import ScopePilotError

FAKE_AO = """#!/bin/sh
echo "ao version 0.15.6 commit deadbeef built 2026-01-01T00:00:00Z"
"""

# An executable placeholder: never run, only resolved via PATH.
FAKE_EXE = "#!/bin/sh\nexit 0\n"


def _write_exe(path, body):
    path.write_text(body)
    path.chmod(0o755)


@pytest.fixture
def fake_bins(tmp_path, monkeypatch):
    """Fake acpx/ao/local CLIs on PATH for real subprocess probes, plus
    fake ``npx``/``opencode`` so the acpx built-in agent resolution and
    legacy ``command`` entries can find their executables."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _write_exe(bindir / "acpx", FAKE_ACPX)
    _write_exe(bindir / "ao", FAKE_AO)
    _write_exe(bindir / "fakecli", FAKE_EXE)
    _write_exe(bindir / "npx", FAKE_EXE)
    _write_exe(bindir / "opencode", FAKE_EXE)
    monkeypatch.setenv("PATH",
                       f"{bindir}{os.pathsep}{os.environ['PATH']}")
    return bindir


def _acpx_script(*, version="0.23.0", envdump=None, homedump=None,
                 canary_rc=0, canary_mode="ok", canary_marker=None,
                 version_rc=0, version_stderr=None):
    """Fake acpx emitting the same ``--format json`` shapes acpx 0.23.0
    writes. canary_mode:
    ``ok``         token in an agent_message_chunk + a successful
                   terminal result (result.stopReason "end_turn");
    ``chunk_only`` assistant chunk with the token but no terminal result;
    ``cancelled``  chunk + terminal result with stopReason "cancelled";
    ``error``      chunk + a JSON-RPC error response;
    ``echo``       token only inside a user_message_chunk prompt echo;
    ``raw``        token as plain stdout text.
    version_rc!=0 makes --version fail after printing version_stderr."""
    lines = ["#!/bin/sh"]
    if envdump:
        lines.append(f'env > "{envdump}"')
    if homedump:
        lines.append(f'echo "$HOME" >> "{homedump}"')
    lines += [
        'for a in "$@"; do',
        '  if [ "$a" = "--version" ]; then',
    ]
    if version_stderr:
        lines.append(f'    echo {version_stderr} >&2')
    if version_rc:
        lines.append(f"    exit {version_rc}")
    else:
        lines.append(f'    echo "{version}"; exit 0')
    lines += [
        "  fi",
        "done",
        'for a in "$@"; do',
        '  case "$a" in *sp-canary-*)',
        '    tok="${a##* }"',
    ]
    if canary_marker:
        lines.append(f'    : > "{canary_marker}"')
    if canary_mode in ("ok", "chunk_only", "cancelled", "error"):
        lines.append(
            '    printf \'{"jsonrpc":"2.0","method":"session/update",'
            '"params":{"sessionId":"s1","update":{"sessionUpdate":'
            '"agent_message_chunk","content":{"type":"text","text":'
            '"%s"}}}}\\n\' "$tok"')
    if canary_mode == "ok":
        lines.append(
            '    printf \'{"jsonrpc":"2.0","id":7,"result":{"stopReason":'
            '"end_turn","sessionId":"s1"}}\\n\'')
    elif canary_mode == "cancelled":
        lines.append(
            '    printf \'{"jsonrpc":"2.0","id":7,"result":{"stopReason":'
            '"cancelled","sessionId":"s1"}}\\n\'')
    elif canary_mode == "error":
        lines.append(
            '    printf \'{"jsonrpc":"2.0","id":7,"error":{"code":-32603,'
            '"message":"provider blew up"}}\\n\'')
    elif canary_mode == "echo":
        lines.append(
            '    printf \'{"jsonrpc":"2.0","method":"session/update",'
            '"params":{"sessionId":"s1","update":{"sessionUpdate":'
            '"user_message_chunk","content":{"type":"text","text":'
            '"%s"}}}}\\n\' "$a"')
    elif canary_mode == "raw":
        lines.append('    echo "echo $tok"')
    if canary_rc != 0:
        lines.append(f'    echo "fake adapter failure" >&2')
    lines += [
        f"    exit {canary_rc} ;;",
        "  esac",
        "done",
        "exit 1",
    ]
    return "\n".join(lines) + "\n"


# Non-live acpx double: answers --version and, for the canary prompt,
# emits a real `session/update` NDJSON agent_message_chunk carrying the
# synthetic token plus a successful terminal result — the same shapes
# acpx 0.23.0 writes under --format json.
FAKE_ACPX = _acpx_script()


def _make_profile(tmp_path, name="prof-a", config=True):
    """Unit-test profile dir (any location)."""
    prof = tmp_path / name
    (prof / ".acpx").mkdir(parents=True)
    if config is not None:
        (prof / ".acpx" / "config.json").write_text(json.dumps(config))
    return str(prof)


def _home(data_dir, account_id):
    """The convention per-account HOME AcpxRunner builds."""
    return os.path.join(data_dir, "profiles", "acpx", account_id, "home")


def _make_home(data_dir, account_id, config=True):
    """Seed <data>/profiles/acpx/<account>/home with an .acpx config."""
    home = _home(data_dir, account_id)
    os.makedirs(os.path.join(home, ".acpx"), exist_ok=True)
    if config is not None:
        with open(os.path.join(home, ".acpx", "config.json"), "w") as f:
            json.dump(config, f)
    return home


_VALID_CONFIG = {
    "defaultAgent": "opencode",
    "agents": {"opencode": {"command": "opencode acp"}},
    "auth": {"opencode": "env"},
}

_ARGV_CONFIG = {
    "agents": {"opencode": {"argv": ["opencode", "acp"]}},
}


def _enroll_account(conn, clock, account_id, *, backend, launcher=None,
                    credential_ref=None, assurance="operator-attested",
                    provider="opencode", harness="opencode"):
    accounts.enroll(conn, account_id=account_id, provider=provider,
                    harness=harness, alias=account_id, owner="test",
                    credential_ref=credential_ref, now=clock.now())
    accounts.verify(conn, account_id, assurance=assurance,
                    verification_type="canary", now=clock.now())
    accounts.grant(conn, account_id, "p1", "worker", backend)
    if launcher is not None:
        conn.execute("UPDATE accounts SET launcher=? WHERE account_id=?",
                     (launcher, account_id))


def _probe_events(conn):
    return conn.execute(
        "SELECT event_id, kind, actor, payload, created_at FROM events"
        " WHERE kind='readiness.probe' ORDER BY event_id").fetchall()


def _records_blob(records, conn):
    return json.dumps(records) + "\n".join(
        r["payload"] for r in _probe_events(conn))


# ------------------------------------------------------------------
# unit tests: pure helpers, no subprocess or database
# ------------------------------------------------------------------

@pytest.mark.unit
def test_ac3_unit_probe_env_allowlist(monkeypatch):
    """AC-3 unit: probe env carries only allowlisted variables plus the
    requested HOME; secret variables are never inherited."""
    monkeypatch.setenv("SCOPEPILOT_SECRET_SENTINEL", "s3nt1nel")
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    env = readiness._probe_env(home="/prof/x")
    assert env["HOME"] == "/prof/x"
    assert env["PATH"] == "/usr/bin:/bin"
    assert "SCOPEPILOT_SECRET_SENTINEL" not in env
    assert set(env) <= set(readiness._ENV_ALLOWLIST) | {"HOME"}


@pytest.mark.unit
def test_ac3_unit_stderr_digest_content_free():
    """AC-3 unit (C3): arbitrary child output never persists contents —
    diagnostics carry only a byte count and a digest, so unlabeled
    short secrets and unrecognized auth paths cannot leak."""
    secret = "zz-short-9"
    weird_path = "/vault/unlabeled/key.pem"
    d = readiness._stderr_digest(f"failed {secret} see {weird_path}\n")
    assert d["bytes"] > 0 and len(d["sha256"]) == 16
    rendered = json.dumps(d)
    assert secret not in rendered and weird_path not in rendered
    assert readiness._stderr_digest("") is None
    assert readiness._stderr_digest(None) is None


@pytest.mark.unit
def test_ac5_unit_acp_stream_parsing():
    """AC-5 unit (C1): assistant text comes only from parsed
    agent_message_chunk updates; terminal status comes only from
    JSON-RPC results carrying stopReason; errors are counted."""
    token = "sp-canary-deadbeef1234"

    def chunk(kind, text):
        return json.dumps({
            "jsonrpc": "2.0", "method": "session/update",
            "params": {"sessionId": "s", "update": {
                "sessionUpdate": kind,
                "content": {"type": "text", "text": text}}}})

    stream = "\n".join([
        # outbound request echoes are not responses or errors
        json.dumps({"jsonrpc": "2.0", "id": 7,
                    "method": "session/prompt",
                    "params": {"prompt": token}}),
        chunk("user_message_chunk", f"prompt says {token}"),
        f"plain text echo {token}",
        "not-json-at-all",
        chunk("agent_message_chunk", "working... "),
        chunk("agent_message_chunk", token),
        # a non-prompt result (no stopReason) is not a terminal result
        json.dumps({"jsonrpc": "2.0", "id": 1,
                    "result": {"protocolVersion": 1}}),
        json.dumps({"jsonrpc": "2.0", "id": 7,
                    "result": {"stopReason": "end_turn"}}),
    ])
    parsed = readiness._parse_acp_stream(stream)
    assert token in parsed["assistant"]
    assert parsed["stop_reasons"] == ["end_turn"]
    assert parsed["rpc_errors"] == 0

    echo_only = "\n".join([
        chunk("user_message_chunk", f"prompt says {token}"),
        f"plain text echo {token}",
    ])
    assert token not in readiness._parse_acp_stream(echo_only)[
        "assistant"]
    assert readiness._parse_acp_stream("") == {
        "assistant": "", "stop_reasons": [], "rpc_errors": 0}
    # cancelled/error terminals are failure evidence
    cancelled = readiness._parse_acp_stream(json.dumps(
        {"jsonrpc": "2.0", "id": 7,
         "result": {"stopReason": "cancelled"}}))
    assert cancelled["stop_reasons"] == ["cancelled"]
    errored = readiness._parse_acp_stream(json.dumps(
        {"jsonrpc": "2.0", "id": 7,
         "error": {"code": -32603, "message": "boom"}}))
    assert errored["rpc_errors"] == 1


@pytest.mark.unit
@pytest.mark.parametrize("config,usable,source,error", [
    (_VALID_CONFIG, True, "config", None),
    (_ARGV_CONFIG, True, "config", None),
    # legacy command + args is rejected by acpx when the command has
    # whitespace (parseLegacyAgentEntry) -> whole config invalid
    ({"agents": {"opencode": {"command": "opencode acp", "args": []}}},
     False, None, "agents.opencode-command-with-whitespace-and-args"),
    # shape errors that acpx also rejects
    ({"agents": {"opencode": {"argv": []}}},
     False, None, "agents.opencode-argv-not-non-empty-strings"),
    ({"agents": {"opencode": {"argv": ["opencode", "acp"],
                              "command": "opencode acp"}}},
     False, None, "agents.opencode-argv-mixed-with-command"),
    ({"agents": {"opencode": {"command": "opencode", "args": "acp"}}},
     False, None, "agents.opencode-args-not-strings"),
    ({"agents": {"opencode": {"command": "  "}}},
     False, None, "agents.opencode-empty-command"),
    ({"agents": {"opencode": 7}},
     False, None, "agents.opencode-agent-not-an-object"),
    # an invalid *other* agent entry invalidates the whole config too
    ({"agents": {"claude": 5, "opencode": {"argv": ["opencode"]}}},
     False, None, "agents.claude-agent-not-an-object"),
    # invalid scalar fields acpx parses
    ({"agents": {"opencode": {"command": "opencode"}},
      "defaultPermissions": "bogus"},
     False, None, "defaultPermissions-invalid"),
    ({"format": "yaml"}, False, None, "format-invalid"),
    ({"authPolicy": "maybe"}, False, None, "authPolicy-invalid"),
    ({"nonInteractivePermissions": "prompt"},
     False, None, "nonInteractivePermissions-invalid"),
    ({"ttl": "5"}, False, None, "ttl-invalid"),
    ({"timeout": -1}, False, None, "timeout-invalid"),
    ({"queueMaxDepth": 0}, False, None, "queueMaxDepth-invalid"),
    ({"disableExec": "yes"}, False, None, "disableExec-invalid"),
    ({"auth": {"opencode": 5}}, False, None, "auth-invalid"),
    ({"mcpServers": {}}, False, None, "mcpServers-not-an-array"),
    ({"mcpServers": [{"name": "s"}]},
     False, None, "mcpServers[0]-command-empty"),
    # valid config without an opencode override -> built-in resolution
    ({"agents": {"claude": {"command": "fakecli"}}},
     True, "builtin", None),
    # absent agents map -> built-in resolution
    ({}, True, "builtin", None),
])
def test_ac3_unit_profile_agent_validation(tmp_path, config, usable,
                                           source, error):
    """AC-3 unit (C2/A2): a profile is usable only when the config
    satisfies every field acpx parses and the pinned agent resolves —
    via config override or the built-in registry — to an executable
    present on the probe PATH."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for name in ("opencode", "npx", "fakecli"):
        _write_exe(bindir / name, FAKE_EXE)
    prof = _make_profile(tmp_path, config=config)
    info = readiness._profile_info(prof, search_path=str(bindir))
    assert info["usable"] is usable
    if source:
        assert info["agent_source"] == source
    if error:
        assert info.get("config_error") == error \
            or info.get("agent_error") == error


@pytest.mark.unit
def test_ac3_unit_profile_executable_must_exist(tmp_path):
    """AC-3 unit (C2): a syntactically valid configured agent whose
    executable is missing is not usable; same for the built-in agent
    when npx is absent."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    prof = _make_profile(tmp_path, config={
        "agents": {"opencode": {"command": "definitely-missing-exe"}}})
    info = readiness._profile_info(prof, search_path=str(bindir))
    assert info["usable"] is False
    assert info["agent_error"] == "agent-executable-not-found"
    # built-in resolution also requires its executable (npx)
    empty = _make_profile(tmp_path, name="prof-empty", config=None)
    info = readiness._profile_info(empty, search_path=str(bindir))
    assert info["agent_source"] == "builtin"
    assert info["agent_executable"] == "npx"
    assert info["usable"] is False
    # with npx present the same configless profile is usable (F2)
    _write_exe(bindir / "npx", FAKE_EXE)
    info = readiness._profile_info(empty, search_path=str(bindir))
    assert info["usable"] is True


@pytest.mark.unit
def test_ac3_unit_config_parse_failures(tmp_path):
    """AC-3 unit (C2/A2): invalid or non-object config.json is not
    usable; a missing profile still resolves through the built-in
    registry (acpx tolerates absent config) but reports present=False."""
    prof = _make_profile(tmp_path, config=None)
    bad = _make_profile(tmp_path, name="prof-bad", config=None)
    with open(os.path.join(bad, ".acpx", "config.json"), "w") as f:
        f.write("{not json")
    assert readiness._profile_info(bad)["config"] == "invalid"
    assert readiness._profile_info(bad)["usable"] is False
    with open(os.path.join(prof, ".acpx", "config.json"), "w") as f:
        f.write("[1,2]")
    assert readiness._profile_info(prof)["config"] == "invalid"
    # entirely absent profile: not present, built-in resolution decides
    info = readiness._profile_info(str(tmp_path / "nonexistent"),
                                   search_path="/nonexistent-dir")
    assert info["present"] is False
    assert info["usable"] is False


@pytest.mark.unit
def test_ac3_unit_local_status():
    """AC-3 unit: launcher validation without executing the workload."""
    assert readiness._local_status(None)["ready"] is False
    st = readiness._local_status('no-such-bin-xyz "{packet}"')
    assert st["binary_found"] is False and st["ready"] is False
    st = readiness._local_status('/bin/true --packet "{packet_file}"')
    assert st["binary_found"] is True and st["ready"] is True
    st = readiness._local_status("/bin/true --no-slot")
    assert st["binary_found"] is True and st["ready"] is False


@pytest.mark.unit
def test_ac3_unit_account_home_matches_runner(tmp_path):
    """AC-3 unit (F1/A3): the probed per-account HOME is exactly the
    path AcpxRunner builds under its profile_dir."""
    data_dir = str(tmp_path / "data")
    assert readiness._account_home("acc-x", data_dir) == os.path.join(
        data_dir, "profiles", "acpx", "acc-x", "home")


@pytest.mark.unit
def test_ac5_unit_canary_pin_refusals():
    """AC-5 unit (C4): a paid model or non-pinned agent is refused before
    any probe or subprocess runs."""
    with pytest.raises(ScopePilotError):
        readiness.run_readiness(None, "/x", canary=True,
                                canary_model="opencode/kimi-k2")
    with pytest.raises(ScopePilotError):
        readiness.run_readiness(None, "/x", canary=True,
                                canary_agent="claude")


@pytest.mark.unit
def test_ac5_live_canary_requires_explicit_enrollment(monkeypatch):
    """AC-5: without enrollment env the live canary must skip; the guard
    never fabricates a live ok in non-live runs."""
    monkeypatch.delenv("SCOPEPILOT_LIVE_CANARY", raising=False)
    monkeypatch.delenv("SCOPEPILOT_LIVE_ACPX_PROFILE", raising=False)
    assert _live_enrollment() is None
    monkeypatch.setenv("SCOPEPILOT_LIVE_CANARY", "1")
    assert _live_enrollment() is None            # profile still missing
    monkeypatch.setenv("SCOPEPILOT_LIVE_ACPX_PROFILE", "/tmp/prof")
    assert _live_enrollment() == "/tmp/prof"


# ------------------------------------------------------------------
# integration tests: real subprocess probes + sqlite persistence
# ------------------------------------------------------------------

@pytest.mark.integration
def test_ac3_ac5_cli_json_acpx_and_local(tmp_path, fake_bins, capsys):
    """AC-3/AC-5: CLI JSON reports adapter/AO versions, backend readiness,
    skipped canary and assurance for acpx and local grants."""
    data_dir = str(tmp_path / "data")
    conn = connect(data_dir)
    clock = FakeClock()
    migrate(conn, clock)
    _make_home(data_dir, "acc-opc", _VALID_CONFIG)
    # a decoy credential_ref must NOT select the probed HOME (F1)
    decoy = _make_profile(tmp_path, name="decoy", config=None)
    _enroll_account(conn, clock, "acc-opc", backend="acpx",
                    credential_ref=decoy)
    _enroll_account(conn, clock, "acc-local", backend="local",
                    launcher='fakecli -p "{packet}"',
                    provider="anthropic", harness="claude-code",
                    assurance="provider-verified")
    conn.close()

    rc = cli.main(["--data-dir", data_dir, "readiness"])
    assert rc == 0
    out = capsys.readouterr().out
    records = json.loads(out)
    assert len(records) == 2

    acpx_rec = next(r for r in records if r["account_id"] == "acc-opc")
    assert acpx_rec["backend"] == "acpx"
    assert acpx_rec["adapter_version"] == "0.23.0"
    assert acpx_rec["ao_version"] == "0.15.6"
    assert acpx_rec["backend_ready"] is True
    assert acpx_rec["canary_result"] == "skipped"
    assert acpx_rec["assurance"] == "operator-attested"
    assert acpx_rec["grants"] == [{"project_id": "p1", "role": "worker"}]
    prof = acpx_rec["diagnostics"]["profile"]
    assert prof["usable"] is True
    assert prof["agent_source"] == "config"
    assert prof["agents"] == ["opencode"]
    assert prof["executable_found"] is True

    local_rec = next(r for r in records if r["account_id"] == "acc-local")
    assert local_rec["backend"] == "local"
    assert local_rec["adapter_version"] is None
    assert local_rec["ao_version"] == "0.15.6"
    assert local_rec["backend_ready"] is True
    assert local_rec["canary_result"] == "skipped"
    assert local_rec["assurance"] == "provider-verified"
    assert local_rec["diagnostics"]["launcher"]["binary"] == "fakecli"

    # neither the decoy credential_ref nor the probed HOME leaks
    assert decoy not in out
    assert _home(data_dir, "acc-opc") not in out


@pytest.mark.integration
def test_ac3_persistence_append_only(tmp_path, fake_bins):
    """AC-3 (C5): every probe record lands in events as readiness.probe
    with the complete returned record as payload; a second run appends
    new evidence instead of overwriting."""
    data_dir = str(tmp_path / "data")
    clock = FakeClock()
    conn = connect(data_dir)
    migrate(conn, clock)
    _make_home(data_dir, "acc-opc", _VALID_CONFIG)
    _enroll_account(conn, clock, "acc-opc", backend="acpx")
    _enroll_account(conn, clock, "acc-local", backend="local",
                    launcher='fakecli -p "{packet}"',
                    provider="anthropic", harness="claude-code")
    conn.close()

    expected = []
    for _ in range(2):
        conn = connect(data_dir)
        records = readiness.run_readiness(conn, data_dir, now=clock.now())
        assert len(records) == 2
        expected.extend(records)
        conn.close()

    conn = connect(data_dir)
    rows = _probe_events(conn)
    assert len(rows) == 4
    assert all(r["actor"] == "coordinator" for r in rows)
    assert all(r["created_at"] for r in rows)
    # complete persisted payloads, field for field, in append order
    for row, rec in zip(rows, expected):
        assert json.loads(row["payload"]) == rec
    pairs = sorted(
        (json.loads(r["payload"])["account_id"],
         json.loads(r["payload"])["backend"]) for r in rows)
    assert pairs == [("acc-local", "local"), ("acc-local", "local"),
                     ("acc-opc", "acpx"), ("acc-opc", "acpx")]
    conn.close()


@pytest.mark.integration
def test_ac3_profile_usability_requires_valid_agent(tmp_path,
                                                    fake_bins):
    """AC-3 (C2/A2/F2): backend_ready requires the pinned adapter and a
    resolved usable agent — config overrides and the built-in registry
    both count, invalid config or a missing executable do not."""
    data_dir = str(tmp_path / "data")
    conn = connect(data_dir)
    clock = FakeClock()
    migrate(conn, clock)
    variants = {
        "acc-ok": _VALID_CONFIG,
        "acc-badagent": {"agents": {"opencode": {"argv": []}}},
        "acc-badfield": {"defaultPermissions": "bogus"},
        "acc-cmdargs": {"agents": {"opencode":
                                 {"command": "opencode acp", "args": []}}},
        "acc-missexe": {"agents": {"opencode":
                                  {"command": "definitely-missing-exe"}}},
        "acc-nocfg": None,        # absent config -> built-in (F2)
        "acc-builtin": {},        # config w/o override -> built-in (F2)
    }
    for acc, cfg in variants.items():
        _make_home(data_dir, acc, cfg)
        _enroll_account(conn, clock, acc, backend="acpx")
    records = readiness.run_readiness(conn, data_dir, now=clock.now())
    by_acc = {r["account_id"]: r for r in records}
    ready = {a: r["backend_ready"] for a, r in by_acc.items()}
    assert ready == {"acc-ok": True, "acc-badagent": False,
                     "acc-badfield": False, "acc-cmdargs": False,
                     "acc-missexe": False, "acc-nocfg": True,
                     "acc-builtin": True}
    prof = by_acc["acc-badagent"]["diagnostics"]["profile"]
    assert prof["config_error"] == \
        "agents.opencode-argv-not-non-empty-strings"
    prof = by_acc["acc-cmdargs"]["diagnostics"]["profile"]
    assert prof["config_error"] == \
        "agents.opencode-command-with-whitespace-and-args"
    prof = by_acc["acc-badfield"]["diagnostics"]["profile"]
    assert prof["config_error"] == "defaultPermissions-invalid"
    prof = by_acc["acc-missexe"]["diagnostics"]["profile"]
    assert prof["agent_error"] == "agent-executable-not-found"
    for acc in ("acc-nocfg", "acc-builtin"):
        prof = by_acc[acc]["diagnostics"]["profile"]
        assert prof["agent_source"] == "builtin", acc
        assert prof["agent_executable"] == "npx"
        assert prof["usable"] is True
    # every record still reports the pinned adapter version
    assert all(r["adapter_version"] == "0.23.0" for r in records)
    conn.close()


@pytest.mark.integration
def test_ac3_builtin_agent_needs_executable(tmp_path, monkeypatch):
    """AC-3 (F2): the built-in opencode agent makes a configless profile
    usable only while its executable (npx) is on PATH."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _write_exe(bindir / "acpx", FAKE_ACPX)
    _write_exe(bindir / "ao", FAKE_AO)
    # PATH with no npx anywhere (the host has /usr/bin/npx)
    monkeypatch.setenv("PATH", str(bindir))
    data_dir = str(tmp_path / "data")
    conn = connect(data_dir)
    clock = FakeClock()
    migrate(conn, clock)
    _make_home(data_dir, "acc-opc", None)
    _enroll_account(conn, clock, "acc-opc", backend="acpx")

    records = readiness.run_readiness(conn, data_dir, canary=True,
                                      now=clock.now())
    prof = records[0]["diagnostics"]["profile"]
    assert prof["agent_source"] == "builtin"
    assert prof["agent_error"] == "agent-executable-not-found"
    assert records[0]["backend_ready"] is False
    assert records[0]["canary_result"] == "failed"
    assert records[0]["diagnostics"]["canary"][
        "refused"] == "profile-not-usable"

    _write_exe(bindir / "npx", FAKE_EXE)
    records = readiness.run_readiness(conn, data_dir, canary=True,
                                      now=clock.now())
    prof = records[0]["diagnostics"]["profile"]
    assert prof["usable"] is True
    assert records[0]["backend_ready"] is True
    assert records[0]["canary_result"] == "ok"
    conn.close()


@pytest.mark.integration
def test_ac3_probe_failures_and_env_hygiene(tmp_path, monkeypatch):
    """AC-3: mismatched/missing acpx and AO failures are recorded per
    record; probe children never inherit secret environment."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    envdump = tmp_path / "child.env"
    _write_exe(bindir / "acpx",
               _acpx_script(version="0.22.0", envdump=envdump))
    _write_exe(bindir / "ao", "#!/bin/sh\necho 'ao version 9.9.9'\n")
    _write_exe(bindir / "opencode", FAKE_EXE)
    monkeypatch.setenv("PATH",
                       f"{bindir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("SCOPEPILOT_SECRET_SENTINEL", "s3nt1nel-leak-check")

    data_dir = str(tmp_path / "data")
    conn = connect(data_dir)
    clock = FakeClock()
    migrate(conn, clock)
    _make_home(data_dir, "acc-opc", _VALID_CONFIG)
    _enroll_account(conn, clock, "acc-opc", backend="acpx")
    records = readiness.run_readiness(conn, data_dir, canary=True,
                                      now=clock.now())
    assert len(records) == 1
    rec = records[0]
    assert rec["adapter_version"] == "0.22.0"
    assert rec["ao_version"] == "9.9.9"
    assert rec["backend_ready"] is False          # version mismatch
    # C4: the opted-in canary is refused, not run, on an unpinned adapter
    assert rec["canary_result"] == "failed"
    assert rec["diagnostics"]["canary"][
        "refused"] == "adapter-version-mismatch"

    # secret sentinel reached neither child env nor records/events
    assert envdump.exists()
    assert "s3nt1nel-leak-check" not in envdump.read_text()
    blob = _records_blob(records, conn)
    assert "s3nt1nel-leak-check" not in blob
    conn.close()

    # missing acpx: recorded cleanly, AO still probed. Minimal PATH keeps
    # the real installed acpx/ao from being found instead.
    bindir2 = tmp_path / "bin2"
    bindir2.mkdir()
    _write_exe(bindir2 / "ao", "#!/bin/sh\necho 'ao version 0.15.6'\n")
    monkeypatch.setenv("PATH", f"{bindir2}:/usr/bin:/bin")
    conn = connect(data_dir)
    records = readiness.run_readiness(conn, data_dir, now=clock.now())
    rec = records[0]
    assert rec["adapter_version"] is None
    assert rec["backend_ready"] is False
    assert "acpx_version_error" in rec["diagnostics"]
    assert rec["ao_version"] == "0.15.6"
    conn.close()

    # missing AO: recorded per record, acpx fields unaffected
    bindir3 = tmp_path / "bin3"
    bindir3.mkdir()
    _write_exe(bindir3 / "acpx", FAKE_ACPX)
    _write_exe(bindir3 / "opencode", FAKE_EXE)
    monkeypatch.setenv("PATH", f"{bindir3}:/usr/bin:/bin")
    conn = connect(data_dir)
    records = readiness.run_readiness(conn, data_dir, now=clock.now())
    rec = records[0]
    assert rec["ao_version"] is None
    assert "ao_version_error" in rec["diagnostics"]
    assert rec["adapter_version"] == "0.23.0"
    assert rec["backend_ready"] is True
    conn.close()


@pytest.mark.integration
def test_ac3_child_output_never_persisted(tmp_path, monkeypatch):
    """AC-3 (C3): a failing probe emitting an unlabeled short secret and
    an unrecognized auth path on stderr reaches records/events only as a
    classified error plus a content-free digest — never the bytes."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    secret = "zz-9x-short-secret"
    weird_path = "/vault/unlabeled/cred.pem"
    data_dir = str(tmp_path / "data")
    conn = connect(data_dir)
    clock = FakeClock()
    migrate(conn, clock)
    _make_home(data_dir, "acc-opc", _VALID_CONFIG)
    _enroll_account(conn, clock, "acc-opc", backend="acpx")
    monkeypatch.setenv("PATH",
                       f"{bindir}{os.pathsep}{os.environ['PATH']}")
    _write_exe(bindir / "ao", FAKE_AO)
    _write_exe(bindir / "opencode", FAKE_EXE)

    # short unlabeled credential content + unrecognized auth path
    _write_exe(bindir / "acpx", _acpx_script(
        version_rc=7,
        version_stderr=f'"failed credential: {secret} at {weird_path}"'))
    records = readiness.run_readiness(conn, data_dir, canary=True,
                                      now=clock.now())
    rec = records[0]
    assert rec["adapter_version"] is None
    assert rec["backend_ready"] is False
    assert rec["diagnostics"]["acpx_version_error"] == "exit 7"
    dig = rec["diagnostics"]["acpx_stderr"]
    assert dig["bytes"] > 0 and len(dig["sha256"]) == 16
    blob = _records_blob(records, conn)
    assert secret not in blob
    assert weird_path not in blob
    assert "credential" not in rec["diagnostics"]["acpx_version_error"]
    conn.close()


@pytest.mark.integration
def test_ac5_canary_opt_in_failed_and_local_skip(tmp_path, fake_bins):
    """AC-5: --canary records ok/failed from the subprocess boundary;
    local grants stay skipped; paid models and unpinned agents refused."""
    data_dir = str(tmp_path / "data")
    conn = connect(data_dir)
    clock = FakeClock()
    migrate(conn, clock)
    _make_home(data_dir, "acc-opc", _VALID_CONFIG)
    _enroll_account(conn, clock, "acc-opc", backend="acpx")
    _enroll_account(conn, clock, "acc-local", backend="local",
                    launcher='fakecli -p "{packet}"',
                    provider="anthropic", harness="claude-code")

    # healthy canary: token + successful terminal result -> ok
    records = readiness.run_readiness(conn, data_dir, canary=True,
                                      now=clock.now())
    rec = next(r for r in records if r["account_id"] == "acc-opc")
    assert rec["canary_result"] == "ok"
    diag = rec["diagnostics"]["canary"]
    assert diag["token_seen"] is True
    assert diag["assistant_response"] is True
    assert diag["terminal_stops"] == ["end_turn"]
    assert diag["rpc_errors"] == 0

    # failing canary -> failed
    acpx = tmp_path / "bin" / "acpx"
    acpx.write_text(_acpx_script(canary_rc=3))
    acpx.chmod(0o755)
    records = readiness.run_readiness(conn, data_dir, canary=True,
                                      now=clock.now())
    rec = next(r for r in records if r["account_id"] == "acc-opc")
    assert rec["canary_result"] == "failed"
    assert rec["diagnostics"]["canary"]["exit_code"] == 3
    local = next(r for r in records if r["account_id"] == "acc-local")
    assert local["canary_result"] == "skipped"

    # paid model selection is refused before any probe runs
    with pytest.raises(ScopePilotError):
        readiness.run_readiness(conn, data_dir, canary=True,
                                canary_model="opencode/kimi-k2",
                                now=clock.now())
    # non-pinned agent selection is refused the same way (C4)
    with pytest.raises(ScopePilotError):
        readiness.run_readiness(conn, data_dir, canary=True,
                                canary_agent="claude", now=clock.now())
    conn.close()


@pytest.mark.integration
def test_ac5_canary_requires_successful_terminal(tmp_path, fake_bins):
    """AC-5 (C1/A1): ok requires a parsed assistant response carrying the
    token AND a successful terminal result. A token with no terminal
    result, a cancelled/error terminal, a prompt echo or raw stdout is
    failed — even at exit code zero."""
    data_dir = str(tmp_path / "data")
    conn = connect(data_dir)
    clock = FakeClock()
    migrate(conn, clock)
    _make_home(data_dir, "acc-opc", _VALID_CONFIG)
    _enroll_account(conn, clock, "acc-opc", backend="acpx")

    acpx = tmp_path / "bin" / "acpx"
    cases = {
        # assistant chunk with token, stream ends without a terminal
        "chunk_only": {"stops": [], "errors": 0},
        # token echoed but the turn was cancelled
        "cancelled": {"stops": ["cancelled"], "errors": 0},
        # token echoed but a JSON-RPC error terminated the run
        "error": {"stops": [], "errors": 1},
        # token only inside the echoed user prompt
        "echo": {"stops": [], "errors": 0},
        # token only as raw non-JSON stdout text
        "raw": {"stops": [], "errors": 0},
    }
    for mode, expect in cases.items():
        acpx.write_text(_acpx_script(canary_mode=mode))
        acpx.chmod(0o755)
        records = readiness.run_readiness(conn, data_dir, canary=True,
                                          now=clock.now())
        rec = records[0]
        assert rec["canary_result"] == "failed", mode
        diag = rec["diagnostics"]["canary"]
        assert diag["exit_code"] == 0    # rc 0 + token in stdout != ok
        assert diag["terminal_stops"] == expect["stops"], mode
        assert diag["rpc_errors"] == expect["errors"], mode
        if mode == "chunk_only":
            assert diag["token_seen"] is True
        else:
            assert diag["token_seen"] is (mode in ("cancelled", "error"))
    conn.close()


@pytest.mark.integration
def test_ac5_canary_requires_pinned_and_usable(tmp_path, monkeypatch):
    """AC-5 (C4/F2): the opted-in canary never spawns an unpinned adapter
    or an unusable profile; both record canary_result=failed. A
    configless profile with a resolvable built-in agent may run."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    marker = tmp_path / "canary-ran"
    _write_exe(bindir / "acpx",
               _acpx_script(version="0.22.0",
                            canary_marker=str(marker)))
    _write_exe(bindir / "ao", FAKE_AO)
    _write_exe(bindir / "opencode", FAKE_EXE)
    _write_exe(bindir / "npx", FAKE_EXE)
    monkeypatch.setenv("PATH",
                       f"{bindir}{os.pathsep}{os.environ['PATH']}")

    data_dir = str(tmp_path / "data")
    conn = connect(data_dir)
    clock = FakeClock()
    migrate(conn, clock)
    _make_home(data_dir, "acc-opc", _VALID_CONFIG)
    _enroll_account(conn, clock, "acc-opc", backend="acpx")
    records = readiness.run_readiness(conn, data_dir, canary=True,
                                      now=clock.now())
    rec = records[0]
    assert rec["canary_result"] == "failed"
    assert rec["diagnostics"]["canary"][
        "refused"] == "adapter-version-mismatch"
    assert not marker.exists()          # canary never spawned

    # pinned adapter but invalid configured agent -> refused, no spawn
    _write_exe(bindir / "acpx",
               _acpx_script(canary_marker=str(marker)))
    _make_home(data_dir, "acc-bad",
               {"agents": {"opencode": {"argv": []}}})
    _enroll_account(conn, clock, "acc-bad", backend="acpx")
    # configless profile: built-in resolution is usable (F2) -> runs
    _make_home(data_dir, "acc-builtin", None)
    _enroll_account(conn, clock, "acc-builtin", backend="acpx")
    records = readiness.run_readiness(conn, data_dir, canary=True,
                                      now=clock.now())
    rec = next(r for r in records if r["account_id"] == "acc-bad")
    assert rec["canary_result"] == "failed"
    assert rec["diagnostics"]["canary"]["refused"] == "profile-not-usable"
    ok = next(r for r in records if r["account_id"] == "acc-opc")
    assert ok["canary_result"] == "ok"  # pinned + usable still runs
    builtin = next(r for r in records
                   if r["account_id"] == "acc-builtin")
    assert builtin["canary_result"] == "ok"   # built-in agent runs
    assert marker.exists()              # and only usable accounts spawned
    conn.close()


@pytest.mark.integration
def test_ac5_readiness_uses_runner_home(tmp_path, fake_bins):
    """AC-5 (F1/A3): the HOME readiness probes and canaries against is
    byte-identical to the HOME AcpxRunner builds for the same account —
    <data>/profiles/acpx/<account>/home — never credential_ref."""
    from scopepilot.runners import AcpxRunner

    data_dir = str(tmp_path / "data")
    conn = connect(data_dir)
    clock = FakeClock()
    migrate(conn, clock)
    homedump = tmp_path / "homes.txt"
    acpx = tmp_path / "bin" / "acpx"
    acpx.write_text(_acpx_script(homedump=str(homedump)))
    acpx.chmod(0o755)

    # enrolled credential_ref is a decoy dir; the runner HOME must win
    decoy = _make_profile(tmp_path, name="decoy", config=None)
    _enroll_account(conn, clock, "acc-x", backend="acpx",
                    credential_ref=decoy)
    _make_home(data_dir, "acc-x", _VALID_CONFIG)

    # 1) the real AcpxRunner launches the account: capture its HOME
    runner = AcpxRunner(os.path.join(data_dir, "profiles", "acpx"),
                        acpx_path=str(acpx))
    workdir = tmp_path / "work"
    workdir.mkdir()
    handle = runner.start({"attempt_id": "at1", "account_id": "acc-x",
                           "cwd": str(workdir), "prompt": "ping"})
    info = runner.inspect(handle)
    assert info["status"] in ("running", "exited")
    handle_state = json.loads(
        (tmp_path / "data" / "profiles" / "acpx" /
         "handles.json").read_text())
    runner_home = handle_state["handles"][handle]["home"]

    # 2) readiness probes and canaries the same account
    records = readiness.run_readiness(conn, data_dir, canary=True,
                                      now=clock.now())
    rec = records[0]
    assert rec["canary_result"] == "ok"

    homes = homedump.read_text().split()
    # --version probe + canary used the convention home, never the decoy
    canary_home = os.path.join(data_dir, "profiles", "acpx", "acc-x",
                               "home")
    assert runner_home == canary_home
    assert all(h == runner_home for h in homes)
    assert decoy not in homes
    conn.close()


def _live_enrollment():
    """Explicit live enrollment evidence: both env vars required. A
    globally installed acpx binary alone is not enrollment."""
    if os.environ.get("SCOPEPILOT_LIVE_CANARY") != "1":
        return None
    return os.environ.get("SCOPEPILOT_LIVE_ACPX_PROFILE") or None


@pytest.mark.live
@pytest.mark.smoke
def test_live_acpx_opencode_canary(env):
    """AC-5/S2 live: real acpx `opencode` canary against the enrolled
    isolated profile. Requires SCOPEPILOT_LIVE_CANARY=1 and
    SCOPEPILOT_LIVE_ACPX_PROFILE=<existing isolated profile dir>."""
    profile = _live_enrollment()
    if profile is None:
        pytest.skip("live acpx canary requires SCOPEPILOT_LIVE_CANARY=1 "
                    "and SCOPEPILOT_LIVE_ACPX_PROFILE=<profile dir>")
    if not os.path.isdir(profile):
        pytest.skip(f"SCOPEPILOT_LIVE_ACPX_PROFILE is not a directory: "
                    f"{profile}")
    acpx = shutil.which("acpx")
    if not acpx:
        pytest.skip("acpx binary not on PATH")
    _enroll_account(env.conn, env.clock, "live-acpx", backend="acpx",
                    credential_ref=profile)
    # enrolment installs the isolated profile at the convention HOME the
    # runner uses (F1): link it rather than copying credential material
    home = _home(env.data_dir, "live-acpx")
    os.makedirs(os.path.dirname(home), exist_ok=True)
    if not os.path.exists(home):
        os.symlink(os.path.abspath(profile), home)
    records = readiness.run_readiness(
        env.conn, env.data_dir, canary=True, acpx_path=acpx,
        canary_timeout_s=300, now=env.clock.now())
    rec = next(r for r in records if r["account_id"] == "live-acpx")
    assert rec["canary_result"] == "ok", rec["diagnostics"].get("canary")
