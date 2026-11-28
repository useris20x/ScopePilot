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
import subprocess
import tempfile
import uuid

from .db import record_event, tx
from .errors import ScopePilotError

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


def run_readiness(conn, data_dir, *, canary=False,
                  acpx_path=None, ao_path=None, timeout_s=15,
                  canary_timeout_s=180,
                  canary_agent=DEFAULT_CANARY_AGENT,
                  canary_model=DEFAULT_CANARY_MODEL, now=None):
    """Probe every enrolled acpx/local account+backend grant and append
    one ``readiness.probe`` event per record. Returns the records."""
    if canary and canary_agent != DEFAULT_CANARY_AGENT:
        raise ScopePilotError(
            f"canary agent is pinned to {DEFAULT_CANARY_AGENT!r}")
    if canary and not canary_model.startswith("opencode-go/"):
        raise ScopePilotError(
            "canary model must be a subscription opencode-go/* model; "
            "paid opencode/* Zen models are not allowed")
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
            except Exception as e:
                rec["backend_ready"] = False
                rec["diagnostics"]["probe_error"] = _sanitize(str(e))
            records.append(rec)
    with tx(conn):
        for rec in records:
            record_event(conn, "readiness.probe", "coordinator",
                         payload=json.dumps(rec, sort_keys=True), now=now)
    return records
