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
    if canary_mode in ("ok", "chunk_only", "cancelled", "error", "unrelated_terminal"):
        lines.append(
            '    printf \'{"jsonrpc":"2.0","method":"session/update",'
            '"params":{"sessionId":"s1","update":{"sessionUpdate":'
            '"agent_message_chunk","content":{"type":"text","text":'
            '"%s"}}}}\\n\' "$tok"')
    if canary_mode == "ok":
        lines.append(
            '    printf \'{"jsonrpc":"2.0","id":7,"result":{"stopReason":'
            '"end_turn","sessionId":"s1"}}\\n\'')
    elif canary_mode == "unrelated_terminal":
        lines.append(
            '    printf \'{"id":999,"result":{"stopReason":'
            '"end_turn"}}\\n\'')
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
    # cancelled/error terminals are failure evidence (correlated to session/prompt)
    cancelled = readiness._parse_acp_stream("\n".join([
        json.dumps({"jsonrpc": "2.0", "id": 7,
                    "method": "session/prompt",
                    "params": {"prompt": token}}),
        json.dumps({"jsonrpc": "2.0", "id": 7,
                    "result": {"stopReason": "cancelled"}}),
    ]))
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


@pytest.mark.unit
def test_ac3_unit_unhashable_config_values():
    """AC-3 unit (C2): untrusted unhashable JSON values (lists, dicts) in
    config scalar fields must not crash _config_error with TypeError."""
    bad_configs = [
        ({"format": []}, "format-invalid"),
        ({"defaultPermissions": {}}, "defaultPermissions-invalid"),
        ({"authPolicy": []}, "authPolicy-invalid"),
        ({"nonInteractivePermissions": {}}, "nonInteractivePermissions-invalid"),
        ({"mcpServers": [{"name": "s", "type": []}]}, "mcpServers[0]-type-invalid"),
    ]
    for cfg, expected_err in bad_configs:
        err = readiness._config_error(cfg)
        assert err == expected_err, f"Expected {expected_err} for {cfg}, got {err}"


@pytest.mark.unit
def test_ac3_unit_version_content_safe_policy(tmp_path):
    """AC-3 unit (C3): version probes must adhere to a content-safe policy
    and never extract secret tokens in semver suffixes."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    secret = "secretSuffix123"
    _write_exe(bindir / "testver", f'#!/bin/sh\necho "0.23.0-{secret}"\n')
    ver, err, sdig = readiness._probe_version(
        str(bindir / "testver"), "--version", {}, timeout_s=5)
    assert err is None
    assert ver == "0.23.0"
    assert secret not in str(ver)


@pytest.mark.unit
def test_ac3_unit_builtin_agent_opencode_requires_npx(tmp_path):
    """AC-3 unit (M1B-F2 / M1C-F1): built-in opencode agent has no packageExecFallback
    in acpx 0.23.0 and strictly requires npx. Without npx on PATH (even if opencode or
    npm is on PATH), _profile_info must report usable=False (agent-executable-not-found).
    With npx on PATH it reports usable=True."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _write_exe(bindir / "npm", FAKE_EXE)
    _write_exe(bindir / "opencode", FAKE_EXE)
    prof = _make_profile(tmp_path, name="prof-builtin-opc", config=None)
    # opencode + npm present, but no npx -> not usable
    info = readiness._profile_info(prof, search_path=str(bindir))
    assert info["agent_source"] == "builtin"
    assert info["agent_executable"] == "npx"
    assert info["usable"] is False
    assert info["executable_found"] is False
    assert info["agent_error"] == "agent-executable-not-found"

    # with npx added to PATH -> usable=True
    _write_exe(bindir / "npx", FAKE_EXE)
    info_ok = readiness._profile_info(prof, search_path=str(bindir))
    assert info_ok["usable"] is True
    assert info_ok["executable_found"] is True
    assert info_ok["agent_source"] == "builtin"
    assert info_ok["agent_executable"] == "npx"


@pytest.mark.unit
def test_ac3_unit_builtin_agent_package_exec_fallback(tmp_path):
    """AC-3 unit (M1B-F2 / M1C-F1): for a packageExecFallback agent (codex/claude),
    _resolve_builtin_agent / _profile_info resolves via node + bundled
    ../lib/node_modules/npm/bin/npm-cli.js (or installed package) even when npx is absent."""
    # Create a node layout with ../lib/node_modules/npm/bin/npm-cli.js
    nodedir = tmp_path / "custom_node" / "bin"
    nodedir.mkdir(parents=True)
    _write_exe(nodedir / "node", FAKE_EXE)
    npm_cli = tmp_path / "custom_node" / "lib" / "node_modules" / "npm" / "bin" / "npm-cli.js"
    npm_cli.parent.mkdir(parents=True)
    npm_cli.write_text("// dummy npm-cli.js")

    # No npx anywhere in search_path
    prof = _make_profile(tmp_path, name="prof-builtin-codex", config=None)
    info = readiness._profile_info(prof, agent="codex", search_path=str(nodedir))
    assert info["usable"] is True
    assert info["agent_source"] == "builtin"
    assert info["agent_executable"] == "node"
    assert info["executable_found"] is True

    # Same for claude
    info_claude = readiness._profile_info(prof, agent="claude", search_path=str(nodedir))
    assert info_claude["usable"] is True
    assert info_claude["agent_executable"] == "node"

    # Also verify direct _resolve_builtin_agent
    prog, path = readiness._resolve_builtin_agent("codex", search_path=str(nodedir))
    assert prog == "node"
    assert path == str(nodedir / "node")

    # When node has no adjacent npm-cli and npx is absent -> unusable
    empty_bin = tmp_path / "empty_bin"
    empty_bin.mkdir()
    info_none = readiness._profile_info(prof, agent="codex", search_path=str(empty_bin))
    assert info_none["usable"] is False
    assert info_none["executable_found"] is False


@pytest.mark.unit
def test_ac5_unit_acp_stream_degenerate_sessionless_rejected():
    """AC-5 (P3): a degenerate stream with only standalone stop reasons but
    no session or prompt observed must return stop_reasons=[] and never false-positive."""
    stream = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"stopReason": "end_turn"}})
    parsed = readiness._parse_acp_stream(stream)
    assert parsed["stop_reasons"] == []


@pytest.mark.unit
def test_ac5_unit_acp_stream_unrelated_terminal_correlation():
    """AC-5 unit (C1): a token-bearing update for session one paired with an
    unrelated object (id 999 with end_turn) must NOT correlate as a successful terminal."""
    token = "sp-canary-testcorrelate"
    stream = "\n".join([
        json.dumps({
            "jsonrpc": "2.0", "method": "session/update",
            "params": {"sessionId": "s1", "update": {
                "sessionUpdate": "agent_message_chunk",
                "content": {"type": "text", "text": token}}}}),
        json.dumps({"id": 999, "result": {"stopReason": "end_turn"}}),
    ])
    parsed = readiness._parse_acp_stream(stream)
    # The terminal result for id 999 must not correlate with session s1
    assert parsed["stop_reasons"] == []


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
    prof_opc = _make_profile(tmp_path, name="prof-opc", config=_VALID_CONFIG)
    home_opc = _home(data_dir, "acc-opc")
    os.makedirs(os.path.dirname(home_opc), exist_ok=True)
    os.symlink(os.path.abspath(prof_opc), home_opc)
    _enroll_account(conn, clock, "acc-opc", backend="acpx",
                    credential_ref=prof_opc)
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

    # neither the enrolled profile nor the probed HOME leaks
    assert prof_opc not in out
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

    # enrolled credential_ref binds to runner HOME; decoy dir is never used
    decoy = _make_profile(tmp_path, name="decoy", config=None)
    prof_x = _make_profile(tmp_path, name="prof-x", config=_VALID_CONFIG)
    home_x = _home(data_dir, "acc-x")
    os.makedirs(os.path.dirname(home_x), exist_ok=True)
    os.symlink(os.path.abspath(prof_x), home_x)
    _enroll_account(conn, clock, "acc-x", backend="acpx",
                    credential_ref=prof_x)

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
    # --version probe + canary used the convention home (which AcpxRunner
    # seeds into the per-attempt sandbox HOME <inbox>/home under D-12),
    # never the decoy
    canary_home = os.path.join(data_dir, "profiles", "acpx", "acc-x",
                               "home")
    assert handle_state["handles"][handle].get("profile_home") == canary_home
    assert runner_home == os.path.join(
        handle_state["handles"][handle]["inbox"], "home")
    assert all(h in (canary_home, runner_home) for h in homes)
    assert decoy not in homes
    assert prof_x not in homes
    conn.close()


@pytest.mark.integration
def test_ac5_canary_rejects_unrelated_terminal(tmp_path, fake_bins):
    """AC-5 (C1): canary fails when token is emitted in session s1 but the only
    terminal response is from an unrelated object (id 999 with end_turn).
    A correlated terminal response for session s1 succeeds."""
    data_dir = str(tmp_path / "data")
    conn = connect(data_dir)
    clock = FakeClock()
    migrate(conn, clock)
    _make_home(data_dir, "acc-opc", _VALID_CONFIG)
    _enroll_account(conn, clock, "acc-opc", backend="acpx")

    acpx = tmp_path / "bin" / "acpx"
    # Unrelated terminal: token update for s1, but terminal object has id 999
    acpx.write_text(_acpx_script(canary_mode="unrelated_terminal"))
    acpx.chmod(0o755)
    records = readiness.run_readiness(conn, data_dir, canary=True, now=clock.now())
    assert records[0]["canary_result"] == "failed"

    # Matching correlated terminal: succeeds
    acpx.write_text(_acpx_script(canary_mode="ok"))
    acpx.chmod(0o755)
    records2 = readiness.run_readiness(conn, data_dir, canary=True, now=clock.now())
    assert records2[0]["canary_result"] == "ok"
    conn.close()


@pytest.mark.integration
def test_ac3_multi_account_malformed_config_continues(tmp_path, fake_bins, capsys):
    """AC-3 (C2): malformed unhashable JSON in an account config must report
    backend_ready=false for that account and continue probing subsequent accounts."""
    data_dir = str(tmp_path / "data")
    conn = connect(data_dir)
    clock = FakeClock()
    migrate(conn, clock)

    # acc-1 has malformed config with unhashable format: []
    _make_home(data_dir, "acc-1", {"format": []})
    _enroll_account(conn, clock, "acc-1", backend="acpx")

    # acc-2 has valid config
    _make_home(data_dir, "acc-2", _VALID_CONFIG)
    _enroll_account(conn, clock, "acc-2", backend="acpx")
    conn.close()

    rc = cli.main(["--data-dir", data_dir, "readiness"])
    assert rc == 0
    records = json.loads(capsys.readouterr().out)
    assert len(records) == 2

    rec1 = next(r for r in records if r["account_id"] == "acc-1")
    assert rec1["backend_ready"] is False
    assert rec1["diagnostics"]["profile"]["config_error"] == "format-invalid"

    rec2 = next(r for r in records if r["account_id"] == "acc-2")
    assert rec2["backend_ready"] is True


@pytest.mark.integration
def test_ac3_version_probe_redacts_secret_in_version_suffix(tmp_path, monkeypatch):
    """AC-3 (C3): a successful version probe with an arbitrary suffix containing
    a secret token must NOT leak that secret into adapter_version, ao_version,
    diagnostics, records or events."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    secret_acpx = "acpxSecretToken77"
    secret_ao = "aoSecretToken88"
    _write_exe(bindir / "acpx", _acpx_script(version=f"0.23.0-{secret_acpx}"))
    _write_exe(bindir / "ao", f"#!/bin/sh\necho 'ao version 0.15.6-{secret_ao}'\n")
    _write_exe(bindir / "opencode", FAKE_EXE)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")

    data_dir = str(tmp_path / "data")
    conn = connect(data_dir)
    clock = FakeClock()
    migrate(conn, clock)
    _make_home(data_dir, "acc-opc", _VALID_CONFIG)
    _enroll_account(conn, clock, "acc-opc", backend="acpx")

    records = readiness.run_readiness(conn, data_dir, now=clock.now())
    rec = records[0]
    assert rec["adapter_version"] == "0.23.0"
    assert rec["ao_version"] == "0.15.6"
    assert rec["backend_ready"] is True

    blob = _records_blob(records, conn)
    assert secret_acpx not in blob
    assert secret_ao not in blob
    conn.close()


@pytest.mark.integration
def test_ac3_builtin_agent_resolution_integration(tmp_path, monkeypatch):
    """AC-3 (M1B-F2 / M1C-F1):
    1. Built-in opencode without npx on PATH (even with npm and opencode present)
       reports backend_ready=False and canary_result=failed.
    2. With npx present, opencode reports backend_ready=True and canary_result=ok.
    3. Built-in packageExecFallback agent (codex) resolves via node + bundled npm-cli.js
       even when npx is absent from PATH."""
    bindir = tmp_path / "node_env" / "bin"
    bindir.mkdir(parents=True)
    _write_exe(bindir / "acpx", FAKE_ACPX)
    _write_exe(bindir / "ao", FAKE_AO)
    _write_exe(bindir / "npm", FAKE_EXE)
    _write_exe(bindir / "opencode", FAKE_EXE)
    _write_exe(bindir / "node", FAKE_EXE)
    npm_cli = tmp_path / "node_env" / "lib" / "node_modules" / "npm" / "bin" / "npm-cli.js"
    npm_cli.parent.mkdir(parents=True)
    npm_cli.write_text("// dummy npm-cli.js")

    # Notice: npx is NOT in bindir!
    monkeypatch.setenv("PATH", str(bindir))

    data_dir = str(tmp_path / "data")
    conn = connect(data_dir)
    clock = FakeClock()
    migrate(conn, clock)
    _make_home(data_dir, "acc-opc", None)
    _enroll_account(conn, clock, "acc-opc", backend="acpx")

    # 1. Opencode without npx fails readiness / canary even though npm, opencode, node are present
    records = readiness.run_readiness(conn, data_dir, canary=True, now=clock.now())
    rec = records[0]
    assert rec["backend_ready"] is False
    assert rec["canary_result"] == "failed"
    assert rec["diagnostics"]["canary"]["refused"] == "profile-not-usable"
    assert rec["diagnostics"]["profile"]["agent_error"] == "agent-executable-not-found"

    # 2. Add npx -> opencode becomes ready and canary succeeds
    _write_exe(bindir / "npx", FAKE_EXE)
    records_ok = readiness.run_readiness(conn, data_dir, canary=True, now=clock.now())
    rec_ok = records_ok[0]
    assert rec_ok["backend_ready"] is True
    assert rec_ok["canary_result"] == "ok"
    assert rec_ok["diagnostics"]["profile"]["usable"] is True

    # 3. For packageExecFallback agent (codex), probe info resolves via node+npm-cli even without npx
    os.unlink(bindir / "npx")
    home = _home(data_dir, "acc-opc")
    codex_info = readiness._profile_info(home, agent="codex", search_path=str(bindir))
    assert codex_info["usable"] is True
    assert codex_info["agent_source"] == "builtin"
    assert codex_info["agent_executable"] == "node"
    assert codex_info["executable_found"] is True
    conn.close()


@pytest.mark.integration
def test_ac3_account_enroll_path_traversal_rejected(tmp_path):
    """AC-3 (M1C-READY-F2): 'account enroll' with traversal or invalid IDs
    (e.g. '../escape', 'a/b', '') must raise ValueError and never touch,
    delete, or symlink paths outside <data>/profiles/acpx/."""
    data_dir = str(tmp_path / "data")
    clock = FakeClock()
    conn = connect(data_dir)
    migrate(conn, clock)
    conn.close()

    # Create a sensitive canary file and directory outside data_dir
    outside_escape = tmp_path / "escape"
    outside_escape.mkdir()
    canary_file = outside_escape / "canary.txt"
    canary_file.write_text("precious-data")

    outside_b = tmp_path / "b"
    outside_b.write_text("precious-file")

    cred_dir = tmp_path / "creds"
    cred_dir.mkdir()

    invalid_ids = ["../escape", "a/b", "../../outside", "...", "bad/id", ""]
    for bad_id in invalid_ids:
        with pytest.raises(ValueError) as excinfo:
            cli.main([
                "--data-dir", data_dir, "account", "enroll",
                "--id", bad_id,
                "--alias", "test-alias",
                "--provider", "openai",
                "--harness", "codex-cli",
                "--owner", "operator",
                "--credential-ref", str(cred_dir),
            ])
        assert "invalid account_id" in str(excinfo.value) or "traversal" in str(excinfo.value)

    # Verify that paths outside data/profiles/acpx were not deleted or modified
    assert canary_file.exists() and canary_file.read_text() == "precious-data"
    assert outside_b.exists() and outside_b.read_text() == "precious-file"

    # Verify database was not polluted with invalid IDs
    conn2 = connect(data_dir)
    rows = conn2.execute("SELECT account_id FROM accounts").fetchall()
    assert len(rows) == 0
    conn2.close()


@pytest.mark.integration
def test_ac3_ac5_credential_ref_binding(tmp_path, fake_bins, capsys):
    """AC-3/AC-5 (F4): credential_ref must bind to the actual enrolled profile HOME.
    Absent or mismatched binding must NOT produce readiness or canary success.
    Enrolling via CLI creates the binding and produces readiness/canary success."""
    data_dir = str(tmp_path / "data")
    clock = FakeClock()
    conn = connect(data_dir)
    migrate(conn, clock)

    prof_a = _make_profile(tmp_path, name="prof-a", config=_VALID_CONFIG)
    prof_b = _make_profile(tmp_path, name="prof-b", config=_VALID_CONFIG)

    # 1. Enrolled with credential_ref, but binding is absent (convention HOME does not exist)
    _enroll_account(conn, clock, "acc-a", backend="acpx", credential_ref=prof_a)
    records = readiness.run_readiness(conn, data_dir, canary=True, now=clock.now())
    rec_a = next(r for r in records if r["account_id"] == "acc-a")
    assert rec_a["backend_ready"] is False
    assert rec_a["canary_result"] == "failed"
    assert rec_a["diagnostics"]["profile"]["credential_binding"] == "absent"

    # 2. Mismatched binding: convention HOME points to prof_b instead of enrolled prof_a
    home_a = _home(data_dir, "acc-a")
    os.makedirs(os.path.dirname(home_a), exist_ok=True)
    os.symlink(os.path.abspath(prof_b), home_a)

    records = readiness.run_readiness(conn, data_dir, canary=True, now=clock.now())
    rec_a = next(r for r in records if r["account_id"] == "acc-a")
    assert rec_a["backend_ready"] is False
    assert rec_a["canary_result"] == "failed"
    assert rec_a["diagnostics"]["profile"]["credential_binding"] == "mismatched"

    # 3. Enrolling via CLI binds the actual enrolled profile
    conn.close()
    rc = cli.main([
        "--data-dir", data_dir, "account", "enroll",
        "--id", "acc-cli", "--alias", "acc-cli", "--provider", "opencode",
        "--harness", "opencode", "--owner", "test",
        "--credential-ref", prof_a,
        "--grant", "p1:worker:acpx",
    ])
    assert rc == 0
    capsys.readouterr()  # discard CLI stdout

    rc = cli.main(["--data-dir", data_dir, "account", "verify", "--id", "acc-cli",
                   "--assurance", "operator-attested"])
    assert rc == 0
    capsys.readouterr()

    rc = cli.main(["--data-dir", data_dir, "readiness", "--canary"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    rec_cli = next(r for r in out if r["account_id"] == "acc-cli")
    assert rec_cli["backend_ready"] is True
    assert rec_cli["canary_result"] == "ok"
    assert rec_cli["diagnostics"]["profile"]["credential_binding"] == "ok"
    assert prof_a not in json.dumps(rec_cli)  # credential_ref path never leaked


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
