"""S2 readiness probes (§6.1/§6.2, acceptance row S2).

One record per enrolled account+backend grant whose backend is ``acpx`` or
``local``. Probes are non-credentialed by default: pinned adapter/AO
versions, enrolled profile/launcher checks. ``--canary`` opts into the
authenticated acpx canary, which spawns the real adapter against the
account's isolated profile with a subscription ``opencode-go/*`` model.

The per-account HOME probed here is exactly the one ``AcpxRunner.start``
builds for the same account: ``<data>/profiles/acpx/<account_id>/home``
(runners.py; cli._all_runners constructs AcpxRunner with
``<data>/profiles/acpx``). credential_ref is verified against the
convention HOME via ``os.path.samefile``, but is never consulted for HOME
selection, so a successful probe cannot diverge from the HOME the runner
will actually use.

Agent/profile usability mirrors acpx 0.23.0 resolution
(dist/cli.js loadResolvedConfig + input-file resolveInvocationCommand):
a present config must satisfy every field acpx parses (an invalid field
makes the whole CLI fail); the pinned agent resolves from
``config.agents`` when overridden and otherwise from the built-in
registry (opencode -> ``npx -y --package=opencode-ai -- opencode acp``).
Usability requires the resolved executable to exist on the probe PATH.

Every record is appended to the ``events`` table as kind
``readiness.probe`` (actor ``coordinator``) inside a single ``db.tx()``;
repeat runs append evidence, never overwrite it. Arbitrary child output
is never persisted: diagnostics carry classifications, byte counts and
digests only, never subprocess text.
"""

import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
import uuid

from .db import DB_NAME, record_event, tx
from .errors import ScopePilotError
from . import accounts, agent_catalog, policy

PINNED_ACPX_VERSION = "0.23.0"
DEFAULT_CANARY_AGENT = "opencode"
# subscription model only: USD spend must stay 0, never a paid opencode/*
# Zen model or paid fallback
DEFAULT_CANARY_MODEL = "opencode-go/kimi-k3.1-pro"

_ENV_ALLOWLIST = ("PATH", "LANG", "LC_ALL", "TERM", "TMPDIR", "TZ")
# Content-safe semver pattern: strictly extracts major.minor.patch numeric version.
# Suffixes are excluded so child output cannot leak secret tokens into persisted evidence.
_SEMVER = re.compile(r"\b(\d+\.\d+\.\d+)\b")

# acpx 0.23.0 built-in agent argv (agent-registry AGENT_ARGV_REGISTRY).
# With no config.agents override the pinned agent resolves to this argv
# and acpx spawns its first element on the child PATH.
_BUILTIN_AGENT_ARGV = {
    "opencode": ["npx", "-y", "--package=opencode-ai", "--",
                 "opencode", "acp"],
    "codex": ["npx", "-y", "--package=@agentclientprotocol/codex-acp", "--",
              "codex-acp"],
    "claude": ["npx", "-y", "--package=@agentclientprotocol/claude-agent-acp", "--",
               "claude-agent-acp"],
}
# Built-in agents with packageExecFallback: true in acpx 0.23.0 BUILT_IN_AGENT_PACKAGES
_BUILTIN_PACKAGE_EXEC_AGENTS = {
    "codex": "@agentclientprotocol/codex-acp",
    "claude": "@agentclientprotocol/claude-agent-acp",
}

# acpx config validation bounds (toTimerMilliseconds: the millisecond
# value must fit a 32-bit timer).
_ACPX_TIMER_MAX_S = (2**31 - 1) / 1000
_ACPX_PERMISSION_MODES = {"approve-all", "approve-reads", "deny-all"}
_ACPX_NONINTERACTIVE = {"deny", "fail"}
_ACPX_AUTH_POLICIES = {"skip", "fail"}
_ACPX_FORMATS = {"text", "json", "quiet"}
_ACPX_MCP_TYPES = {"http", "sse", "stdio"}
_CMD_WS_OR_QUOTE = re.compile(r"[\s'\"]")

# Successful ACP terminal stop reason for the canary; anything else a
# terminal result reports (cancelled, refusal, max_tokens, ...) is
# failure evidence. Persisted diagnostics map stop reasons onto this
# vocabulary so child-provided strings are never stored verbatim.
_SUCCESS_STOP = "end_turn"
_KNOWN_STOPS = {_SUCCESS_STOP, "cancelled", "canceled", "refusal",
                "max_tokens", "max_turn_requests"}


def _probe_env(home=None):
    """Minimal allowlisted environment; secret variables are never
    inherited by probe children."""
    env = {k: os.environ[k] for k in _ENV_ALLOWLIST if k in os.environ}
    env["HOME"] = home or os.environ.get("HOME", "/tmp")
    return env


def _head(text, limit=200):
    line = (text or "").strip().splitlines()
    return (line[0] if line else "")[:limit]


def _sanitize(text, redact=()):
    """Scrub a system-generated error string before persistence: bound
    to one line and strip known-sensitive paths (the probed HOME).
    Probe children never contribute text to records (see _run_probe),
    so this only guards OS messages such as OSError strings."""
    text = _head(text)
    for path in redact:
        if path:
            text = text.replace(str(path), "<path>")
    return text


def _stderr_digest(text):
    """Content-free fingerprint of child stderr for record diagnostics:
    size + hash let operators correlate failures without any byte of the
    child's output reaching persisted evidence."""
    if not text:
        return None
    raw = text.encode("utf-8", errors="replace")
    return {"bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest()[:16]}


def _run_probe(argv, *, env, timeout_s, cwd=None):
    """Bounded argv subprocess (no shell). The child gets its own process
    group so a timeout cannot orphan agent grandchildren. Raw output is
    returned for in-process parsing only — nothing derived from it may be
    persisted verbatim (digest via _stderr_digest instead)."""
    try:
        proc = subprocess.Popen(
            argv, env=env, cwd=cwd, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, errors="replace", start_new_session=True)
    except OSError as e:
        return {"error": f"spawn failed: {_sanitize(
            e.strerror or str(e), redact=(env.get('HOME'),))}"}
    try:
        out, err = proc.communicate(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        proc.wait()
        return {"error": f"timeout after {timeout_s}s"}
    return {"rc": proc.returncode, "stdout": out or "",
            "stderr": err or "",
            "stderr_digest": _stderr_digest(err)}


def _probe_version(bin_path, flag, env, timeout_s):
    """-> (version, error, stderr_digest). At most one of version/error
    is non-None; the digest is content-free correlation evidence."""
    if not bin_path:
        return None, "binary-not-found", None
    r = _run_probe([bin_path, flag], env=env, timeout_s=timeout_s)
    if "error" in r:
        return None, r["error"], None
    if r["rc"] != 0:
        return None, f"exit {r['rc']}", r["stderr_digest"]
    m = _SEMVER.search(r["stdout"]) or _SEMVER.search(r["stderr"])
    if not m:
        return None, "unparseable-version", r["stderr_digest"]
    return m.group(1), None, r["stderr_digest"]


def _combos(conn):
    """Distinct (account, backend) grant pairs for acpx/local, with the
    grant tuples that advertise them."""
    rows = conn.execute(
        "SELECT a.account_id, a.alias, a.provider, a.harness, a.lifecycle,"
        " a.health, a.enabled, a.assurance, a.launcher, a.credential_ref,"
        " g.backend, g.project_id, g.role"
        " FROM accounts a JOIN account_grants g ON g.account_id=a.account_id"
        " WHERE g.backend IN ('acpx','local')"
        " ORDER BY a.account_id, g.backend, g.project_id, g.role").fetchall()
    combos = {}
    for r in rows:
        key = (r["account_id"], r["backend"])
        c = combos.setdefault(key, {"row": r, "grants": []})
        c["grants"].append({"project_id": r["project_id"],
                            "role": r["role"]})
    return [(c["row"], key[1], c["grants"])
            for key, c in sorted(combos.items())]


def _account_home(account_id, data_dir):
    """The exact per-account HOME AcpxRunner.start uses for this account:
    <data>/profiles/acpx/<account_id>/home (cli._all_runners constructs
    AcpxRunner(<data>/profiles/acpx); runners.py appends
    <account_id>/home). Readiness must probe and canary against this
    path so evidence describes the HOME the runner will actually get."""
    return os.path.join(data_dir, "profiles", "acpx", account_id, "home")


# -- acpx 0.23.0 configuration mirror ------------------------------------
#
# The checks below mirror dist/cli.js parse* validators: acpx throws on
# the first invalid field while loading the global config, so any
# violation means the adapter cannot run with this profile at all.

def _is_number(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _is_str_list(v):
    return isinstance(v, list) and all(isinstance(a, str) for a in v)


def _nv_pairs_ok(v):
    """mcp headers/env: array of {name: non-empty string, value: str}."""
    if v is None:
        return True
    if not isinstance(v, list):
        return False
    return all(isinstance(e, dict)
               and isinstance(e.get("name"), str) and e["name"].strip()
               and isinstance(e.get("value"), str) for e in v)


def _agent_entry_argv(entry):
    """Mirror parseAgentEntry (acpx 0.23.0): -> (argv, error). An entry is
    a dict with either ``argv`` (non-empty string array, argv[0]
    non-empty, mutually exclusive with command/args) or a legacy
    ``command`` (non-empty string; when ``args`` is present the command
    must be a bare executable — acpx rejects whitespace/quotes there).
    A bare command is split the way splitCommandLine does."""
    if not isinstance(entry, dict):
        return None, "agent-not-an-object"
    if "argv" in entry:
        if "command" in entry or "args" in entry:
            return None, "argv-mixed-with-command"
        argv = entry["argv"]
        if (not isinstance(argv, list) or not argv
                or not _is_str_list(argv) or not argv[0]):
            return None, "argv-not-non-empty-strings"
        return list(argv), None
    cmd = entry.get("command")
    if not isinstance(cmd, str) or not cmd.strip():
        return None, "empty-command"
    cmd = cmd.strip()
    if "args" in entry:
        # parseLegacyAgentEntry: with args present the command must be a
        # single unquoted executable.
        if _CMD_WS_OR_QUOTE.search(cmd):
            return None, "command-with-whitespace-and-args"
        args = entry["args"]
        if args is not None and not _is_str_list(args):
            return None, "args-not-strings"
        return [cmd] + list(args or []), None
    try:
        parts = shlex.split(cmd)
    except ValueError:
        return None, "command-unterminated-quote"
    if not parts:
        return None, "empty-command"
    return parts, None


def _mcp_error(servers):
    """Mirror parseMcpServers structural validation."""
    if not isinstance(servers, list):
        return "mcpServers-not-an-array"
    for i, s in enumerate(servers):
        if not isinstance(s, dict):
            return f"mcpServers[{i}]-not-an-object"
        if not isinstance(s.get("name"), str) or not s["name"].strip():
            return f"mcpServers[{i}]-name-empty"
        stype = s.get("type", "stdio")
        if not isinstance(stype, str) or stype not in _ACPX_MCP_TYPES:
            return f"mcpServers[{i}]-type-invalid"
        if stype in ("http", "sse"):
            if not isinstance(s.get("url"), str) or not s["url"].strip():
                return f"mcpServers[{i}]-url-empty"
            if not _nv_pairs_ok(s.get("headers")):
                return f"mcpServers[{i}]-headers-invalid"
        else:
            if not isinstance(s.get("command"), str) \
                    or not s["command"].strip():
                return f"mcpServers[{i}]-command-empty"
            args = s.get("args")
            if args is not None and not _is_str_list(args):
                return f"mcpServers[{i}]-args-invalid"
            if not _nv_pairs_ok(s.get("env")):
                return f"mcpServers[{i}]-env-invalid"
    return None


def _config_error(data):
    """First invalid-field code mirroring acpx's parse order, or None.
    acpx throws while loading config on any of these, so a single bad
    field makes the whole profile unusable."""
    v = data.get("defaultAgent")
    if v is not None and (not isinstance(v, str) or not v.strip()):
        return "defaultAgent-invalid"
    v = data.get("defaultPermissions")
    if v is not None and (not isinstance(v, str) or v not in _ACPX_PERMISSION_MODES):
        return "defaultPermissions-invalid"
    v = data.get("nonInteractivePermissions")
    if v is not None and (not isinstance(v, str) or v not in _ACPX_NONINTERACTIVE):
        return "nonInteractivePermissions-invalid"
    v = data.get("authPolicy")
    if v is not None and (not isinstance(v, str) or v not in _ACPX_AUTH_POLICIES):
        return "authPolicy-invalid"
    v = data.get("ttl")
    if v is not None and (not _is_number(v)
                          or not 0 <= v <= _ACPX_TIMER_MAX_S):
        return "ttl-invalid"
    v = data.get("timeout")
    if v is not None and (not _is_number(v)
                          or not 0 < v <= _ACPX_TIMER_MAX_S):
        return "timeout-invalid"
    v = data.get("queueMaxDepth")
    if v is not None and (not isinstance(v, int) or isinstance(v, bool)
                          or v <= 0):
        return "queueMaxDepth-invalid"
    v = data.get("format")
    if v is not None and (not isinstance(v, str) or v not in _ACPX_FORMATS):
        return "format-invalid"
    agents = data.get("agents")
    if agents is not None:
        if not isinstance(agents, dict):
            return "agents-not-an-object"
        for name, entry in agents.items():
            _, err = _agent_entry_argv(entry)
            if err:
                return f"agents.{name}-{err}"
    auth = data.get("auth")
    if auth is not None:
        if (not isinstance(auth, dict)
                or not all(isinstance(v, str) and v.strip()
                           for v in auth.values())):
            return "auth-invalid"
    servers = data.get("mcpServers")
    if servers is not None:
        err = _mcp_error(servers)
        if err:
            return err
    v = data.get("disableExec")
    if v is not None and not isinstance(v, bool):
        return "disableExec-invalid"
    return None


def _resolve_executable(argv, search_path):
    """Resolve the agent executable the way acpx's
    resolveInstalledExecutable does for the probe: bare names through
    PATH, absolute paths through X_OK. Relative paths (``./agent``)
    resolve against the spawn cwd — an empty canary dir — so they can
    never be established usable here."""
    if not argv:
        return None
    exe = argv[0]
    if "/" in exe:
        if os.path.isabs(exe) and os.path.isfile(exe) \
                and os.access(exe, os.X_OK):
            return exe
        return None
    found = shutil.which(exe, path=search_path)
    return found


def _resolve_builtin_agent(agent_name, search_path):
    """Mirror acpx 0.23.0 agent launch resolution:
    - For packageExecFallback agents (_BUILTIN_PACKAGE_EXEC_AGENTS: codex, claude),
      checks resolveBuiltInAgentLaunch (installed package in node_modules or node
      with adjacent npm-cli.js), falling back to npx.
    - For all other built-in agents (including opencode), resolveBuiltInAgentLaunch
      returns undefined, so acpx strictly spawns argv[0] (npx). Never falls back to
      standalone binary or npm.
    -> (executable_name, resolved_path_or_None)
    """
    wanted = agent_name.strip().lower()
    if wanted in _BUILTIN_PACKAGE_EXEC_AGENTS:
        node = shutil.which("node", path=search_path)
        if node:
            node_dir = os.path.dirname(node)
            pkg_name = _BUILTIN_PACKAGE_EXEC_AGENTS[wanted]
            pkg_dir = os.path.normpath(
                os.path.join(node_dir, "..", "lib", "node_modules", pkg_name))
            npm_cli = os.path.normpath(
                os.path.join(node_dir, "..", "lib", "node_modules", "npm", "bin", "npm-cli.js"))
            alt_npm_cli = os.path.normpath(
                os.path.join(node_dir, "node_modules", "npm", "bin", "npm-cli.js"))
            if os.path.isdir(pkg_dir) or os.path.isfile(npm_cli) or os.path.isfile(alt_npm_cli):
                return "node", node
        npx = shutil.which("npx", path=search_path)
        if npx:
            return "npx", npx
        argv = _BUILTIN_AGENT_ARGV.get(wanted, ["npx"])
        exe_name = os.path.basename(argv[0])
        return exe_name, shutil.which(exe_name, path=search_path)

    argv = _BUILTIN_AGENT_ARGV.get(wanted, [wanted])
    exe_name = os.path.basename(argv[0])
    return exe_name, _resolve_executable(argv, search_path)


def _profile_info(profile_dir, agent=DEFAULT_CANARY_AGENT,
                  search_path=None, credential_ref=None):
    """Non-credentialed profile check mirroring acpx 0.23.0 resolution:
    a present config must satisfy every parsed field; the pinned agent
    resolves from config.agents when overridden, else from the built-in
    registry; the resolved executable must exist on the probe PATH.
    Credential ref, when enrolled, must bind to the convention HOME.
    Auth contents are never read."""
    if search_path is None:
        search_path = os.environ.get("PATH", "")
    info = {"present": bool(profile_dir and os.path.isdir(profile_dir)),
            "usable": False, "config": "absent", "agents": [],
            "auth_configured": False}

    if credential_ref:
        cref_path = os.path.abspath(credential_ref)
        if not os.path.exists(cref_path):
            info["credential_binding"] = "absent"
            info["binding_error"] = "credential-ref-not-found"
            return info
        if not (profile_dir and (os.path.exists(profile_dir) or os.path.islink(profile_dir))):
            info["credential_binding"] = "absent"
            info["binding_error"] = "home-not-found"
            return info
        try:
            if not os.path.samefile(profile_dir, cref_path):
                info["credential_binding"] = "mismatched"
                info["binding_error"] = "credential-binding-mismatch"
                return info
        except OSError:
            info["credential_binding"] = "mismatched"
            info["binding_error"] = "credential-binding-mismatch"
            return info
        info["credential_binding"] = "ok"

    data = {}
    if info["present"]:
        cfg = os.path.join(profile_dir, ".acpx", "config.json")
        if os.path.exists(cfg):
            try:
                with open(cfg) as f:
                    data = json.load(f)
            except (OSError, json.JSONDecodeError):
                data = None
            if not isinstance(data, dict):
                info["config"] = "invalid"
                return info
            try:
                err = _config_error(data)
            except Exception:
                err = "config-invalid"
            if err:
                info["config"] = "invalid"
                info["config_error"] = err
                return info
            info["config"] = "ok"
            info["auth_configured"] = bool(data.get("auth"))
            agents = data.get("agents")
            if isinstance(agents, dict):
                info["agents"] = sorted(agents)
    wanted = agent.strip().lower()
    entry = next((v for k, v in (data.get("agents") or {}).items()
                  if isinstance(k, str) and k.strip().lower() == wanted),
                 None)
    if entry is not None:
        info["agent_source"] = "config"
        argv, err = _agent_entry_argv(entry)
        if err:
            info["agent_error"] = err
            return info
        info["agent_executable"] = os.path.basename(argv[0])
        resolved = _resolve_executable(argv, search_path)
        info["executable_found"] = bool(resolved)
        if not resolved:
            info["agent_error"] = "agent-executable-not-found"
            return info
    else:
        info["agent_source"] = "builtin"
        prog, resolved = _resolve_builtin_agent(wanted, search_path)
        info["agent_executable"] = prog
        info["executable_found"] = bool(resolved)
        if not resolved:
            info["agent_error"] = "agent-executable-not-found"
            return info
    info["usable"] = True
    return info


def _local_status(launcher):
    """Validate the enrolled launcher without executing the workload."""
    st = {"configured": bool(launcher), "ready": False,
          "binary_found": False, "packet_slot": False}
    if not launcher:
        return st
    try:
        argv = shlex.split(launcher)
    except ValueError:
        st["error"] = "unparseable-launcher"
        return st
    if not argv:
        st["error"] = "empty-launcher"
        return st
    prog = argv[0]
    resolved = (prog if os.path.isabs(prog) and os.access(prog, os.X_OK)
                else shutil.which(prog))
    st["binary"] = os.path.basename(resolved or prog)
    st["binary_found"] = bool(resolved)
    st["packet_slot"] = ("{packet}" in launcher
                         or "{packet_file}" in launcher)
    st["ready"] = bool(resolved) and st["packet_slot"]
    return st


def _parse_acp_stream(stdout):
    """Parse the acpx ``--format json`` ACP message stream.

    Returns assistant text, terminal prompt results and JSON-RPC error
    counts. Only ``session/update`` ``agent_message_chunk`` content
    counts as a model response (user echoes and tool output never do);
    a terminal result is a JSON-RPC response whose ``result`` object
    carries a string ``stopReason`` (mirroring acpx's
    parsePromptStopReason); any message with an ``error`` member — from
    the agent or from acpx's own error formatter — is failure evidence.
    Correlated stops bind terminal responses to the prompt session that
    received the assistant response.
    """
    parts = []
    errors = 0
    prompt_sessions = {}
    session_chunks = {}
    session_stops = {}
    standalone_stops = []

    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(msg, dict):
            continue
        is_jsonrpc = (msg.get("jsonrpc") == "2.0")
        if msg.get("error") is not None:
            errors += 1
        result = msg.get("result")
        if is_jsonrpc and "id" in msg and isinstance(result, dict) \
                and isinstance(result.get("stopReason"), str):
            stop = result["stopReason"]
            sid = result.get("sessionId") or prompt_sessions.get(msg["id"])
            if sid:
                session_stops.setdefault(sid, []).append(stop)
            else:
                standalone_stops.append((msg["id"], stop))

        if not is_jsonrpc:
            continue

        method = msg.get("method")
        if method == "session/prompt":
            req_id = msg.get("id")
            params = msg.get("params")
            sid = params.get("sessionId") if isinstance(params, dict) else None
            if req_id is not None:
                prompt_sessions[req_id] = sid
        elif method == "session/update":
            params = msg.get("params")
            sid = params.get("sessionId") if isinstance(params, dict) else None
            update = params.get("update") if isinstance(params, dict) else None
            if not isinstance(update, dict) \
                    or update.get("sessionUpdate") != "agent_message_chunk":
                continue
            content = update.get("content")
            if (isinstance(content, dict) and content.get("type") == "text"
                    and isinstance(content.get("text"), str)):
                text = content["text"]
                parts.append(text)
                if sid:
                    session_chunks.setdefault(sid, []).append(text)
                    for pid, psid in list(prompt_sessions.items()):
                        if psid is None:
                            prompt_sessions[pid] = sid

    for pid, stop in standalone_stops:
        sid = prompt_sessions.get(pid)
        if sid:
            session_stops.setdefault(sid, []).append(stop)
        elif pid in prompt_sessions:
            session_stops.setdefault(f"_req_{pid}", []).append(stop)

    stops = []
    if session_chunks:
        for sid in session_chunks:
            stops.extend(session_stops.get(sid, []))
    elif prompt_sessions:
        for pid, sid in prompt_sessions.items():
            if sid and sid in session_stops:
                stops.extend(session_stops[sid])
            elif f"_req_{pid}" in session_stops:
                stops.extend(session_stops[f"_req_{pid}"])

    return {"assistant": "".join(parts), "stop_reasons": stops,
            "rpc_errors": errors}


def _canary(*, home, acpx_bin, agent, model, timeout_s):
    """Authenticated canary: one harmless prompt through the pinned acpx
    agent against the same per-account HOME AcpxRunner uses. Success
    requires a parsed assistant response carrying the synthetic token
    AND a successful terminal result (stopReason end_turn) correlated
    with the prompt session, with no JSON-RPC error or non-success
    terminal result and exit code zero.
    Returns (canary_result, diagnostics)."""
    if not acpx_bin:
        return "failed", {"detail": "acpx binary not found"}
    if not home:
        return "failed", {"detail": "no isolated profile for account"}
    token = "sp-canary-" + uuid.uuid4().hex[:12]
    prompt = f"Reply with exactly this token and nothing else: {token}"
    argv = [acpx_bin, "--format", "json", "--model", model,
            agent, "exec", prompt]
    cwd = tempfile.mkdtemp(prefix="scopepilot-canary-")
    try:
        r = _run_probe(argv, env=_probe_env(home=home),
                       timeout_s=timeout_s, cwd=cwd)
    finally:
        shutil.rmtree(cwd, ignore_errors=True)
    if "error" in r:
        return "failed", {"detail": r["error"]}
    stream = _parse_acp_stream(r["stdout"])
    seen = token in stream["assistant"]
    terminal_ok = bool(stream["stop_reasons"]) and all(
        s == _SUCCESS_STOP for s in stream["stop_reasons"])
    diag = {"exit_code": r["rc"],
            "assistant_response": bool(stream["assistant"]),
            "token_seen": seen,
            "terminal_stops": [s if s in _KNOWN_STOPS else "<other>"
                               for s in stream["stop_reasons"]],
            "rpc_errors": stream["rpc_errors"]}
    if r["stderr_digest"]:
        diag["stderr"] = r["stderr_digest"]
    ok = (r["rc"] == 0 and seen and terminal_ok
          and stream["rpc_errors"] == 0)
    return ("ok" if ok else "failed"), diag


def _record(row, backend, grants, ao_version):
    return {
        "account_id": row["account_id"],
        "alias": row["alias"],
        "provider": row["provider"],
        "harness": row["harness"],
        "backend": backend,
        "grants": grants,
        "lifecycle": row["lifecycle"],
        "enabled": bool(row["enabled"]),
        "health": row["health"],
        "assurance": row["assurance"],
        "adapter_version": None,
        "ao_version": ao_version,
        "backend_ready": False,
        "canary_result": "skipped",
        "diagnostics": {},
    }


def preflight_catalog_models(conn, data_dir, *, search_path=None,
                             timeout_s=15, now=None):
    """Run live model-list preflight (AC-C6) for enrolled catalog accounts
    whose agent defines ``model_list_argv`` (e.g. ``agy models``).

    Updates ``account_models`` and ``account_catalog_meta`` inside a
    transaction and appends one ``account.model_preflight`` event per
    probed account. Never leaks raw child output.
    """
    cat = agent_catalog.load_catalog(data_dir=data_dir)
    rows = conn.execute(
        "SELECT account_id, enabled FROM accounts ORDER BY account_id"
    ).fetchall()
    results = {}
    targets = []
    for r in rows:
        found = cat.find_account(r["account_id"])
        if found is None:
            continue
        agent, acct = found
        if not agent.model_list_argv:
            continue
        if not r["enabled"]:
            continue
        if not acct.enabled:
            meta = accounts.get_catalog_meta(conn, acct.account_id)
            if not (acct.owner_evidence or (meta and meta.get("owner_evidence"))):
                continue
        usable, _reason = agent_catalog.check_account_usability(
            agent, acct, search_path=search_path)
        if not usable:
            continue
        res = agent_catalog.probe_account_models(
            agent, acct, search_path=search_path, timeout_s=timeout_s)
        if res is not None:
            targets.append((acct.account_id, agent, res))
            results[acct.account_id] = res
    if targets:
        with tx(conn):
            for aid, agent, res in targets:
                accounts.record_model_preflight(
                    conn, aid, agent=agent, result=res, now=now)
    return results


def check_agents_pooled(conn, data_dir, *, search_path=None,
                        catalog=None, db_error=None):
    """AC-C4 check ``agents.pooled`` (read-only safe): fails naming the
    agent/account when any usable enabled catalog account is not enrolled
    or belongs to no pool; disabled accounts pass with their reason shown."""
    try:
        cat = catalog or agent_catalog.load_catalog(data_dir=data_dir)
    except agent_catalog.CatalogError as e:
        return {
            "name": "agents.pooled",
            "status": "fail",
            "reason": f"catalog-malformed: {_sanitize(str(e), redact=(data_dir,))}",
            "usable_unpooled": [],
            "disabled": [],
            "unusable": [],
            "pooled": [],
        }
    if conn is None:
        return {
            "name": "agents.pooled",
            "status": "fail",
            "reason": db_error or "db-unavailable",
            "usable_unpooled": [],
            "disabled": [],
            "unusable": [],
            "pooled": [],
        }

    enrolled_rows = {
        r["account_id"]: bool(r["enabled"])
        for r in conn.execute(
            "SELECT account_id, enabled FROM accounts").fetchall()
    }
    pool_map: dict[str, list[str]] = {}
    for r in conn.execute(
            "SELECT account_id, pool_name FROM pools"
            " ORDER BY account_id, pool_name").fetchall():
        pool_map.setdefault(r["account_id"], []).append(r["pool_name"])

    meta_map: dict[str, dict] = {}
    if accounts._table_exists(conn, "account_catalog_meta"):
        for r in conn.execute(
                "SELECT account_id, signed_out, disabled_reason, owner_evidence"
                " FROM account_catalog_meta").fetchall():
            meta_map[r["account_id"]] = dict(r)

    usable_unpooled = []
    disabled = []
    unusable = []
    pooled = []

    for agent, acct in cat.iter_accounts():
        aid = acct.account_id
        meta = meta_map.get(aid) or {}
        usable, u_reason = agent_catalog.check_account_usability(
            agent, acct, search_path=search_path)
        if usable and meta.get("signed_out"):
            usable = False
            u_reason = "signed-out"

        is_enrolled = aid in enrolled_rows
        db_enabled = enrolled_rows.get(aid, acct.enabled)
        has_evidence = bool(acct.owner_evidence or meta.get("owner_evidence"))
        if is_enrolled:
            eff_enabled = (db_enabled
                           if (acct.enabled or has_evidence) else False)
        else:
            eff_enabled = acct.enabled

        if not eff_enabled:
            why = (acct.disabled_reason or meta.get("disabled_reason")
                   or "disabled")
            disabled.append({
                "agent": agent.agent_id,
                "account_id": aid,
                "reason": why,
                "enrolled": is_enrolled,
            })
            continue
        if not usable:
            unusable.append({
                "agent": agent.agent_id,
                "account_id": aid,
                "reason": u_reason,
                "status": f"unusable({u_reason})",
            })
            continue
        if not is_enrolled:
            usable_unpooled.append({
                "agent": agent.agent_id,
                "account_id": aid,
                "reason": "not-enrolled",
            })
            continue
        ac_pools = pool_map.get(aid, [])
        if not ac_pools:
            usable_unpooled.append({
                "agent": agent.agent_id,
                "account_id": aid,
                "reason": "no-pool",
            })
            continue
        pooled.append({
            "agent": agent.agent_id,
            "account_id": aid,
            "pools": ac_pools,
        })

    disabled_note = (
        "; disabled: " + ", ".join(
            f"{d['agent']}/{d['account_id']} ({d['reason']})"
            for d in disabled)
        if disabled else ""
    )
    if usable_unpooled:
        missing_txt = ", ".join(
            f"{u['agent']}/{u['account_id']} ({u['reason']})"
            for u in usable_unpooled)
        return {
            "name": "agents.pooled",
            "status": "fail",
            "reason": (f"usable catalog account(s) not enrolled/pooled: "
                       f"{missing_txt}{disabled_note}"),
            "usable_unpooled": usable_unpooled,
            "disabled": disabled,
            "unusable": unusable,
            "pooled": pooled,
        }
    return {
        "name": "agents.pooled",
        "status": "pass",
        "reason": (f"all {len(pooled)} usable catalog account(s) enrolled "
                   f"and pooled{disabled_note}"),
        "usable_unpooled": [],
        "disabled": disabled,
        "unusable": unusable,
        "pooled": pooled,
    }


def run_readiness(conn, data_dir, *, canary=False,
                  acpx_path=None, ao_path=None, timeout_s=15,
                  canary_timeout_s=180,
                  canary_agent=DEFAULT_CANARY_AGENT,
                  canary_model=DEFAULT_CANARY_MODEL, now=None,
                  include_agents_pooled=False,
                  preflight_models=True):
    """Probe every enrolled acpx/local account+backend grant and append
    one ``readiness.probe`` event per record. Returns the records."""
    if canary and canary_agent != DEFAULT_CANARY_AGENT:
        raise ScopePilotError(
            f"canary agent is pinned to {DEFAULT_CANARY_AGENT!r}")
    if canary and not canary_model.startswith("opencode-go/"):
        raise ScopePilotError(
            "canary model must be a subscription opencode-go/* model; "
            "paid opencode/* Zen models are not allowed")
    preflight_results = (
        preflight_catalog_models(conn, data_dir, timeout_s=timeout_s, now=now)
        if preflight_models else {}
    )
    combos = _combos(conn)
    records = []
    if combos:
        probe_path = os.environ.get("PATH", "")
        ao_bin = ao_path or shutil.which("ao")
        ao_version, ao_err, ao_sdig = _probe_version(
            ao_bin, "--version", _probe_env(), timeout_s)
        acpx_bin = acpx_path or shutil.which("acpx")
        for row, backend, grants in combos:
            rec = _record(row, backend, grants, ao_version)
            if ao_err:
                rec["diagnostics"]["ao_version_error"] = ao_err
                if ao_sdig:
                    rec["diagnostics"]["ao_stderr"] = ao_sdig
            try:
                if backend == "acpx":
                    home = _account_home(row["account_id"], data_dir)
                    cref = row["credential_ref"]
                    pinfo = _profile_info(home, agent=canary_agent,
                                          search_path=probe_path,
                                          credential_ref=cref)
                    rec["diagnostics"]["profile"] = pinfo
                    version, err, sdig = _probe_version(
                        acpx_bin, "--version",
                        _probe_env(home=home), timeout_s)
                    rec["adapter_version"] = version
                    if err:
                        rec["diagnostics"]["acpx_version_error"] = err
                        if sdig:
                            rec["diagnostics"]["acpx_stderr"] = sdig
                    rec["backend_ready"] = bool(
                        version == PINNED_ACPX_VERSION and pinfo["usable"])
                    if canary:
                        # The real canary may only run the pinned adapter
                        # against a usable resolved agent; anything else is
                        # recorded failed, never silently ok.
                        if version != PINNED_ACPX_VERSION:
                            result, detail = "failed", {
                                "refused": "adapter-version-mismatch",
                                "adapter_version": version}
                        elif not pinfo["usable"]:
                            result, detail = "failed", {
                                "refused": "profile-not-usable"}
                        else:
                            # AcpxRunner creates this HOME on start; mirror
                            # that so the canary sees the same directory the
                            # first real attempt would.
                            os.makedirs(home, mode=0o700, exist_ok=True)
                            os.chmod(home, 0o700)
                            result, detail = _canary(
                                home=home, acpx_bin=acpx_bin,
                                agent=canary_agent, model=canary_model,
                                timeout_s=canary_timeout_s)
                        rec["canary_result"] = result
                        rec["diagnostics"]["canary"] = detail
                else:
                    st = _local_status(row["launcher"])
                    rec["diagnostics"]["launcher"] = st
                    rec["backend_ready"] = st["ready"]
                pf = preflight_results.get(row["account_id"])
                if pf is not None:
                    rec["diagnostics"]["model_preflight"] = {
                        "status": pf.get("status"),
                        "unavailable": pf.get("unavailable", []),
                        "unknown": pf.get("unknown", []),
                        "error": pf.get("error"),
                    }
                    if pf.get("status") == "signed-out":
                        rec["backend_ready"] = False
            except Exception as e:
                rec["backend_ready"] = False
                rec["diagnostics"]["probe_error"] = _sanitize(str(e))
            records.append(rec)
    pooled_check = check_agents_pooled(conn, data_dir)
    with tx(conn):
        for rec in records:
            record_event(conn, "readiness.probe", "coordinator",
                         payload=json.dumps(rec, sort_keys=True), now=now)
        record_event(conn, "readiness.agents_pooled", "coordinator",
                     payload=json.dumps(pooled_check, sort_keys=True), now=now)
    if include_agents_pooled:
        return records + [pooled_check]
    return records


# ------------------------------------------------------------------
# M15 / AC-P1: production readiness gate (`readiness --production`)
#
# Named checks, each {"name", "status", "reason"}; status is one of
# "pass", "fail", "skipped", "info" — only "fail" fails the gate.
# The gate is strictly read-only: SELECTs, stat() and bounded
# subprocess probes only. It never calls migrate() (which rewrites
# hold triggers on every invocation), never appends events, never
# writes state and never creates temp files; an unmigrated or
# unreadable DB surfaces as failing checks rather than being repaired.
# DB reads use a ``mode=ro&immutable=1`` URI open, which writes nothing
# — but is only a CORRECT read when no -wal/-shm sidecars exist, so a
# live or crashed-mid-checkpoint WAL fails the db checks closed
# ("stop the coordinator first") instead of reading a stale main file
# (D-198; _open_ro).

_PROD_BACKUP_MAX_AGE_S = 24 * 3600
_NET_PROBE_TIMEOUT_S = 15
# Project absence is decided only by the read-only
# `ao project list --json` contract: a failed or malformed list can never
# masquerade as absence — unqueryable fails the gate, it does not skip
# (D-198/D-199).
# In-sandbox probe: exit 0 when the loopback target accepts, 42 when
# the connect fails — anything else means the probe itself broke.
_NET_PROBE = (
    "import socket,sys\n"
    "s=socket.socket()\n"
    "s.settimeout(5)\n"
    "try:\n"
    "    s.connect(('127.0.0.1',%d))\n"
    "except OSError:\n"
    "    sys.exit(42)\n"
    "sys.exit(0)\n")


def _prod_check(name, status, reason):
    return {"name": name, "status": status, "reason": reason}


def _bwrap_prefix(bwrap, *, isolated):
    """The verifier-sandbox argv shape (M15/AC-V1): host root read-only,
    private /tmp, die-with-parent; ``isolated`` adds --unshare-net."""
    argv = [bwrap, "--unshare-user", "--uid", "1500",
            "--gid", "1500", "--ro-bind", "/", "/",
            "--dev", "/dev", "--proc", "/proc",
            "--tmpfs", "/tmp"]
    if isolated:
        argv.append("--unshare-net")
    argv += ["--die-with-parent", "--new-session", "--"]
    return argv


def _tcp_probe(prefix_argv, port, timeout_s=_NET_PROBE_TIMEOUT_S):
    """-> the probe's returncode (0 reachable / 42 unreachable), or
    None when the probe itself could not run (spawn error/timeout)."""
    argv = list(prefix_argv) + [sys.executable, "-c",
                                _NET_PROBE % port]
    try:
        r = subprocess.run(argv, stdin=subprocess.DEVNULL,
                           capture_output=True, text=True,
                           timeout=timeout_s)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.returncode


# Operator escape hatch read by verifier._sandbox_mode (M15/AC-V1):
# 'bwrap' (default) sandboxes every check; 'off' runs them directly.
# The literal is duplicated here because this gate must judge the
# DEPLOYED verifier behavior, not import the module that owns it.
_VERIFIER_SANDBOX_ENV = "SCOPEPILOT_VERIFIER_SANDBOX"
_VERIFIER_SANDBOX_MODES = ("bwrap", "off")


def _prod_verifier_sandbox(*, timeout_s=_NET_PROBE_TIMEOUT_S):
    """verifier_sandbox: a TCP probe under bwrap --unshare-net cannot
    reach the network. A loopback listener is the target — no external
    connectivity needed, and a fresh netns has nothing on 127.0.0.1.
    Controls prove the probe is meaningful: the host must reach the
    listener, and bwrap WITHOUT --unshare-net must too (otherwise a
    broken sandbox argv would masquerade as network isolation).

    The probe only proves the sandbox WORKS; it says nothing about
    whether the live verifier uses it. SCOPEPILOT_VERIFIER_SANDBOX=off
    (the operator escape hatch) or an invalid mode — which makes
    run_check raise — means production checks would run without
    isolation, so the gate fails before probing."""
    name = "verifier_sandbox"
    mode = os.environ.get(_VERIFIER_SANDBOX_ENV)
    if mode is not None and str(mode).strip():
        mode = str(mode).strip().lower()
        if mode == "off":
            return _prod_check(
                name, "fail",
                f"{_VERIFIER_SANDBOX_ENV}=off: verifier checks run "
                "without sandbox isolation")
        if mode not in _VERIFIER_SANDBOX_MODES:
            return _prod_check(
                name, "fail",
                f"invalid {_VERIFIER_SANDBOX_ENV}={mode!r}: expected "
                f"one of {', '.join(_VERIFIER_SANDBOX_MODES)}")
    bwrap = shutil.which("bwrap")
    if not bwrap:
        return _prod_check(name, "fail", "bwrap-not-found")
    try:
        lsock = socket.socket()
        lsock.bind(("127.0.0.1", 0))
        lsock.listen(4)
        port = lsock.getsockname()[1]
    except OSError as e:
        return _prod_check(name, "fail",
                           f"probe-listen-failed: {_sanitize(str(e))}")
    try:
        host_rc = _tcp_probe([], port, timeout_s)
        if host_rc != 0:
            return _prod_check(
                name, "fail", f"control-unreachable rc={host_rc}")
        shared_rc = _tcp_probe(
            _bwrap_prefix(bwrap, isolated=False), port, timeout_s)
        if shared_rc != 0:
            return _prod_check(
                name, "fail",
                f"bwrap-shared-net-probe rc={shared_rc} "
                "(sandbox argv broken or userns unavailable)")
        iso_rc = _tcp_probe(
            _bwrap_prefix(bwrap, isolated=True), port, timeout_s)
    finally:
        lsock.close()
    if iso_rc == 42:
        return _prod_check(
            name, "pass", "bwrap --unshare-net probe cannot reach network")
    if iso_rc == 0:
        return _prod_check(
            name, "fail", "network reachable inside bwrap --unshare-net")
    return _prod_check(name, "fail",
                       f"isolated-probe-inconclusive rc={iso_rc}")


def _prod_data_dir_private(data_dir):
    """data_dir_private: data dir mode 0700; scopepilot.db and any
    present WAL sidecars mode 0600 (SQLite gives sidecars the db
    file's mode, so a private db keeps them private)."""
    name = "data_dir_private"
    try:
        dmode = stat.S_IMODE(os.stat(data_dir).st_mode)
    except OSError as e:
        return _prod_check(
            name, "fail",
            "data-dir-unreadable: " + _sanitize(
                str(e), redact=(data_dir,))[:160])
    db = os.path.join(data_dir, DB_NAME)
    modes = {}
    for suffix in ("", "-wal", "-shm"):
        try:
            modes[suffix or "db"] = stat.S_IMODE(
                os.stat(db + suffix).st_mode)
        except OSError:
            if not suffix:
                return _prod_check(name, "fail", "db-missing")
    detail = " ".join(f"{k}={oct(v)}" for k, v in sorted(modes.items()))
    bad = [k for k, v in modes.items() if v != 0o600]
    if dmode != 0o700 or bad:
        return _prod_check(
            name, "fail",
            f"data_dir_mode={oct(dmode)} {detail} "
            "(want dir 0700, db files 0600)")
    return _prod_check(name, "pass",
                       f"data_dir_mode=0700 {detail}")


def _prod_backup_recent(data_dir, now, conn=None):
    """backup_recent: the newest VALID completed backup of THIS data dir
    under its own backups root — ``<data_dir>/backups/`` — must be younger
    than 24 h. A backup counts only when promotion.validate_backup proves
    the completion manifest (written last by promotion.backup) exactly
    matches the payload file digests, the backed-up DB passes a read-only
    quick_check, and the persistent source identity in that backup matches
    the current source. Validation performs no writes; when the source DB
    cannot be read correctly it fails closed. The completion manifest's
    mtime is the backup completion time. A future-dated manifest fails
    closed."""
    from . import promotion
    name = "backup_recent"
    root = os.path.join(data_dir, "backups")
    candidates = []
    if os.path.isdir(root):
        for dirpath, _dirs, files in os.walk(root):
            if DB_NAME in files:
                candidates.append(dirpath)
    if not candidates:
        return _prod_check(name, "fail",
                           f"no {DB_NAME} backup under {root}")
    ordered = []
    for backup_dir in sorted(set(candidates)):
        manifest = os.path.join(
            backup_dir, promotion.BACKUP_MANIFEST_NAME)
        try:
            completed_hint = os.lstat(manifest).st_mtime
        except OSError:
            completed_hint = None
        ordered.append((completed_hint is not None, completed_hint or 0.0,
                        backup_dir))
    ordered.sort(reverse=True)
    newest, invalid = None, []
    for _has_manifest, _hint, backup_dir in ordered:
        ok, reason, completed = promotion.validate_backup(
            backup_dir, source_data_dir=data_dir, source_conn=conn)
        if ok:
            newest = (completed, backup_dir)
            break
        invalid.append((backup_dir, reason))
    if newest is None:
        detail = ""
        if invalid:
            bad_path, bad_reason = invalid[0]
            detail = f" newest-invalid={bad_path} ({bad_reason})"
        return _prod_check(
            name, "fail", f"no valid completed backup under {root}{detail}")
    newest, newest_dir = newest
    newest_path = os.path.join(newest_dir, promotion.BACKUP_MANIFEST_NAME)
    if newest > now:
        return _prod_check(
            name, "fail",
            f"newest backup completion is in the future "
            f"(now-newest={int(newest - now)}s) path={newest_path}")
    age = now - newest
    if age <= _PROD_BACKUP_MAX_AGE_S:
        return _prod_check(name, "pass",
                           f"newest valid backup age={int(age)}s "
                           f"path={newest_path}")
    return _prod_check(
        name, "fail",
        f"newest valid backup age={int(age)}s exceeds "
        f"{_PROD_BACKUP_MAX_AGE_S}s path={newest_path}")


def _prod_worker_slots(conn, db_error=None):
    """worker_slots: >0 global worker slots configured (the rows
    ``run start --worker-slots`` / ensure_worker_slots create)."""
    name = "worker_slots"
    if conn is None:
        return _prod_check(name, "fail", db_error or "db-unavailable")
    total = conn.execute(
        "SELECT COUNT(*) FROM worker_slots").fetchone()[0]
    free = conn.execute(
        "SELECT COUNT(*) FROM worker_slots"
        " WHERE attempt_id IS NULL").fetchone()[0]
    if total > 0:
        return _prod_check(name, "pass",
                           f"worker_slots={total} free={free}")
    return _prod_check(name, "fail", "no worker slots configured")


def _prod_accounts(conn, project_id, now, db_error=None):
    """accounts: >=1 enabled, healthy, active account holding a worker
    grant — for ``project_id`` when given, any project otherwise. The
    'fake' backend never counts: a test double is not a production
    worker. Health mirrors accounts.eligibility: 'ok', or 'cooldown'
    whose cooldown_until has already passed."""
    name = "accounts"
    if conn is None:
        return _prod_check(name, "fail", db_error or "db-unavailable")
    grant = "g.role='worker' AND g.backend != 'fake'"
    params = [now]
    if project_id:
        grant += " AND g.project_id=?"
        params.append(project_id)
    rows = conn.execute(
        "SELECT a.account_id FROM accounts a"
        " WHERE a.enabled=1 AND a.lifecycle='active'"
        " AND (a.health='ok' OR (a.health='cooldown'"
        "      AND COALESCE(a.cooldown_until,0) <= ?))"
        " AND EXISTS (SELECT 1 FROM account_grants g"
        "   WHERE g.account_id=a.account_id AND " + grant + ")"
        " ORDER BY a.account_id LIMIT 50", params).fetchall()
    scope = f" for project {project_id}" if project_id else ""
    if rows:
        ids = ", ".join(r["account_id"] for r in rows[:5])
        more = f" (+{len(rows) - 5} more)" if len(rows) > 5 else ""
        return _prod_check(name, "pass",
                           f"{len(rows)} eligible worker account(s){scope}:"
                           f" {ids}{more}")
    return _prod_check(name, "fail",
                       "no enabled healthy account with a worker grant"
                       + scope)


def _prod_project_mode(conn, project_id, db_error=None):
    """project_mode: shadow|live from projects.policy — informational
    only, never a failure."""
    name = "project_mode"
    if not project_id:
        return _prod_check(name, "skipped", "no --project")
    if conn is None:
        return _prod_check(name, "fail", db_error or "db-unavailable")
    row = conn.execute(
        "SELECT policy FROM projects WHERE project_id=?",
        (project_id,)).fetchone()
    if row is None:
        return _prod_check(name, "skipped",
                           f"project {project_id} not found")
    try:
        mode = policy.project_mode(row["policy"])
    except Exception as e:
        return _prod_check(name, "info",
                           "unreadable policy: "
                           + _sanitize(str(e))[:120])
    return _prod_check(name, "info", f"mode={mode}")


def _prod_ao_adapter(data_dir, project_id):
    """ao_adapter: existence comes only from the read-only
    ``ao project list --json``. A valid response has exactly the
    top-level ``projects`` list, and every row carries a valid id;
    absence there skips the check. A failed/malformed list fails
    closed — absence is never inferred from error text (D-198/D-199).
    A listed project must then pass the existing get/enabled status
    check; any get error fails."""
    name = "ao_adapter"
    if not project_id:
        return _prod_check(name, "skipped", "no --project")
    from . import ao_adapter
    if not ao_adapter._PROJECT_ID_RE.match(project_id):
        return _prod_check(name, "fail", "invalid AO project id")
    try:
        listed = ao_adapter.run_ao(["project", "list", "--json"],
                                   parse_json=True)
    except ScopePilotError as e:
        if getattr(e, "pre_exec", False):
            return _prod_check(
                name, "fail",
                "ao-unavailable: cannot determine whether the AO "
                "project exists (" + _sanitize(
                    str(e), redact=(data_dir,))[:120] + ")")
        return _prod_check(
            name, "fail",
            "ao-probe-failed: " + _sanitize(
                str(e), redact=(data_dir,))[:160])
    except Exception as e:
        return _prod_check(
            name, "fail",
            "ao-probe-error: " + _sanitize(str(e))[:160])
    malformed = (
        not isinstance(listed, dict) or set(listed) != {"projects"}
        or not isinstance(listed["projects"], list))
    ids = set()
    if not malformed:
        for entry in listed["projects"]:
            if not isinstance(entry, dict):
                malformed = True
                break
            pid = entry.get("id")
            if (not isinstance(pid, str)
                    or not ao_adapter._PROJECT_ID_RE.match(pid)):
                malformed = True
                break
            ids.add(pid)
    if malformed:
        return _prod_check(name, "fail", "ao-project-list-malformed")
    if project_id not in ids:
        return _prod_check(name, "skipped", "ao-project-absent")
    try:
        word = ao_adapter.status(data_dir, project_id)
    except ScopePilotError as e:
        return _prod_check(
            name, "fail",
            "ao-probe-failed: " + _sanitize(
                str(e), redact=(data_dir,))[:160])
    except Exception as e:
        return _prod_check(
            name, "fail",
            "ao-probe-error: " + _sanitize(str(e))[:160])
    if word == "enabled":
        return _prod_check(name, "pass", "ao-adapter-enabled")
    return _prod_check(name, "fail", f"ao-adapter-{word}")


def _prod_worker_network(conn, project_id, db_error=None):
    """worker_network: production workers must not use the historical
    shared host network. Isolated egress is the secure default; this gate
    fails when it is explicitly disabled or its user-mode networking
    dependencies are absent. The mechanism itself is integration-tested
    against loopback/abstract-UNIX isolation and outbound HTTPS."""
    name = "worker_network"
    if conn is None:
        return _prod_check(name, "fail", db_error or "db-unavailable")
    if shutil.which("slirp4netns") is None:
        return _prod_check(name, "fail", "slirp4netns-not-found")
    if shutil.which("unshare") is None:
        return _prod_check(name, "fail", "unshare-not-found")
    if shutil.which("bwrap") is None:
        return _prod_check(name, "fail", "bwrap-not-found")
    try:
        if project_id:
            rows = conn.execute(
                "SELECT project_id, policy FROM projects WHERE project_id=?",
                (project_id,)).fetchall()
        else:
            rows = conn.execute(
                "SELECT project_id, policy FROM projects").fetchall()
    except sqlite3.Error as e:
        return _prod_check(name, "fail", "db-error: " + _sanitize(str(e)))
    shared = []
    invalid = []
    for row in rows:
        try:
            pol = json.loads(row["policy"] or "{}")
        except (TypeError, ValueError):
            invalid.append(row["project_id"])
            continue
        mode = pol.get("worker_network_isolation", "slirp4netns")
        if mode == "shared":
            shared.append(row["project_id"])
        elif mode != "slirp4netns":
            invalid.append(row["project_id"])
    if invalid:
        return _prod_check(
            name, "fail",
            "invalid worker_network_isolation in " + ",".join(sorted(invalid)))
    if shared:
        return _prod_check(
            name, "fail",
            "shared host network explicitly enabled for "
            + ",".join(sorted(shared)))
    return _prod_check(name, "pass", "slirp4netns controlled egress")


def _prod_agents_pooled(conn, data_dir, db_error=None):
    res = check_agents_pooled(conn, data_dir, db_error=db_error)
    return _prod_check(res["name"], res["status"], res["reason"])


def run_production_readiness(conn, data_dir, *, project_id=None, now=None,
                             db_error=None, include_agents_pooled=False):
    """AC-P1: the ``readiness --production`` gate. Returns the named
    check list in fixed order; each entry is
    {"name", "status", "pass"|"fail"|"skipped"|"info", "reason"}.
    Strictly read-only — a check that raises is recorded as a failure
    rather than aborting the gate. ``db_error`` is the reason the db
    could not be opened read-only (None when ``conn`` is live); the
    db-backed checks report it instead of a generic db-unavailable."""
    now = time.time() if now is None else now
    checks = [
        ("verifier_sandbox", lambda: _prod_verifier_sandbox()),
        ("worker_network",
         lambda: _prod_worker_network(conn, project_id, db_error)),
        ("data_dir_private", lambda: _prod_data_dir_private(data_dir)),
        ("backup_recent", lambda: _prod_backup_recent(data_dir, now, conn)),
        ("worker_slots",
         lambda: _prod_worker_slots(conn, db_error)),
        ("accounts",
         lambda: _prod_accounts(conn, project_id, now, db_error)),
        ("project_mode",
         lambda: _prod_project_mode(conn, project_id, db_error)),
        ("ao_adapter", lambda: _prod_ao_adapter(data_dir, project_id)),
    ]
    if include_agents_pooled:
        checks.append(
            ("agents.pooled",
             lambda: _prod_agents_pooled(conn, data_dir, db_error)))
    results = []
    for name, fn in checks:
        try:
            results.append(fn())
        except Exception as e:
            results.append(_prod_check(
                name, "fail",
                "check-error: " + _sanitize(
                    str(e), redact=(data_dir,))[:160]))
    return results


def _db_stability_snapshot(data_dir):
    """-> ``(snapshot, error)``. The snapshot records both the absence of
    SQLite sidecars and the DB identity/content metadata (inode, size and
    mtime_ns) that must remain unchanged across every immutable read."""
    path = os.path.abspath(os.path.join(data_dir, DB_NAME))
    if not os.path.isfile(path):
        return None, "db-missing"
    for suffix in ("-wal", "-shm", "-journal"):
        if os.path.lexists(path + suffix):
            return None, (
                "db-sidecars-present: stop the coordinator first so "
                "SQLite checkpoints the WAL and removes the "
                "scopepilot.db-wal/-shm files before a read-only open")
    try:
        st = os.stat(path)
    except OSError as e:
        return None, "db-unreadable: " + _sanitize(
            str(e), redact=(data_dir,))[:160]
    return {"sidecars_absent": ("-wal", "-shm", "-journal"),
            "st_ino": st.st_ino, "st_size": st.st_size,
            "st_mtime_ns": st.st_mtime_ns}, None


def _open_ro(data_dir, stability=None):
    """-> ``(conn, error)``: a strictly read-only connection on
    ``<data_dir>/scopepilot.db``, or ``(None, reason)``. When ``stability``
    is a dict, its ``before`` entry records the pre-open sidecar/inode/
    size/mtime_ns snapshot for the caller's post-read comparison.

    The gate's read-only contract covers the DATA DIR, including SQLite
    sidecars, so the db is opened through a ``mode=ro&immutable=1`` URI:
    immutable tells SQLite the file cannot change, so it takes no locks
    and never creates ``-shm``/``-wal`` — verified: the open produces
    no sidecars and committed rows read back, and nothing in the data
    dir changes (no temp copies, no snapshots — D-198).

    immutable is a CORRECT read only when no WAL state exists: with a
    ``-wal`` sidecar the main file alone is stale — verified: an
    immutable open silently misses committed WAL frames — and recovering
    them would write the wal-index next to the db. So ANY ``-wal``,
    ``-shm`` or rollback ``-journal`` sidecar fails closed with "stop
    the coordinator first" (a cleanly stopped coordinator checkpoints
    and removes them) rather than risk reporting a stale image as
    healthy."""
    path = os.path.abspath(os.path.join(data_dir, DB_NAME))
    before, error = _db_stability_snapshot(data_dir)
    if error:
        return None, error
    if stability is not None:
        stability["before"] = before
    uri = ("file:" + urllib.parse.quote(path)
           + "?mode=ro&immutable=1")
    conn = None
    try:
        conn = sqlite3.connect(uri, uri=True)
        conn.row_factory = sqlite3.Row
        # Force the file open + schema read now so an unreadable or
        # corrupt db fails here, not inside a check.
        conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
    except (OSError, sqlite3.Error) as e:
        if conn is not None:
            conn.close()
        return None, "db-unreadable: " + _sanitize(
            str(e), redact=(data_dir,))[:160]
    return conn, None


def run_production_gate(data_dir, *, project_id=None, now=None,
                        include_agents_pooled=False):
    """The ``readiness --production`` CLI entry point. Reads the DB
    through a strictly read-only ``mode=ro&immutable=1`` open — no temp
    copies, no sidecar writes, nothing created anywhere — and returns
    the named check list; db-backed checks report the open's failure
    reason (missing db, live WAL sidecars, unreadable file) instead of
    being repaired. After all reads it repeats the sidecar/inode/size/
    mtime_ns snapshot; any difference means a coordinator became active
    during the immutable read, so DB-derived results fail closed and the
    operator must rerun the gate."""
    now = time.time() if now is None else now
    stability = {}
    conn, db_error = _open_ro(data_dir, stability)
    try:
        results = run_production_readiness(
            conn, data_dir, project_id=project_id, now=now,
            db_error=db_error,
            include_agents_pooled=include_agents_pooled)
        if conn is not None:
            after, stability_error = _db_stability_snapshot(data_dir)
            if stability_error or after != stability.get("before"):
                reason = ("db-changed-during-read: coordinator active, "
                          "rerun")
                for result in results:
                    db_backed = result["name"] in (
                        "backup_recent", "worker_slots", "accounts",
                        "agents.pooled") \
                        or (result["name"] == "project_mode" and project_id)
                    if db_backed:
                        result["status"] = "fail"
                        result["reason"] = reason
        return results
    finally:
        if conn is not None:
            conn.close()
