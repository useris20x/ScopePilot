import contextlib
import fcntl
import glob
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from typing import Protocol

from . import sandbox

OUTCOMES = ("completed", "needs_decision", "retryable_failure",
            "permanent_failure", "unknown")


def _pid_alive(pid) -> bool:
    """/proc state: zombies ("Z") report alive to kill(pid,0) — check the
    state char so a terminated child reads as exited."""
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[0] != "Z"
    except (FileNotFoundError, IndexError, PermissionError):
        pass
    try:
        os.kill(pid, 0)
        return True
    except (ProcessLookupError, PermissionError, OverflowError,
            TypeError):
        return False


def _proc_identity(pid):
    """(boot_id, starttime) of a live process — the identity recorded at
    launch so a reconstructed runner can prove a pid is still the child
    it spawned before signalling it (PID-reuse guard)."""
    try:
        with open("/proc/sys/kernel/random/boot_id") as f:
            boot = f.read().strip()
        with open(f"/proc/{pid}/stat") as f:
            start = f.read().rsplit(")", 1)[1].split()[19]
        return (boot, start)
    except (OSError, IndexError):
        return None


def _owned_pid(pid, identity):
    """PID-reuse guard (policy: signal only on matching boot ID and
    start time). 'ours' — live process matches the recorded identity;
    'gone' — pid dead or held by a different process (the child is
    provably dead either way); 'unverifiable' — identity missing or
    unreadable, so the pid must never be signalled."""
    if not _pid_alive(pid):
        return "gone"
    if not identity:
        return "unverifiable"
    live = _proc_identity(pid)
    if live is None:
        return "unverifiable"
    return "ours" if live == tuple(identity) else "gone"


class Runner(Protocol):
    """§6.4 runner contract. Adapters declare supported operations;
    `probe` is optional and supports post-crash reconciliation."""

    name: str

    def start(self, packet: dict) -> str: ...          # -> external handle
    def inspect(self, handle: str) -> dict: ...
    def send_answer(self, handle: str, decision: str) -> None: ...
    def cancel(self, handle: str) -> None: ...
    def collect(self, handle: str) -> dict: ...         # -> {"outcome": ...}


class FakeRunner:
    """Controllable provider double. State persists on disk so it survives
    a simulated coordinator restart inside one test."""

    name = "fake"

    def __init__(self, state_path: str):
        self.state_path = state_path
        self._fail_next_start = False

    # -- test controls -----------------------------------------------------
    def fail_next_start(self):
        self._fail_next_start = True

    # -- runner contract ---------------------------------------------------
    def start(self, packet: dict) -> str:
        if self._fail_next_start:
            self._fail_next_start = False
            raise RuntimeError("fake runner: injected start failure")
        attempt_id = packet["attempt_id"]
        handle = f"fake-{attempt_id}"
        state = self._load()
        state["handles"][handle] = {
            "attempt_id": attempt_id, "status": "running",
            "packet_digest": packet.get("packet_digest"),
        }
        self._save(state)
        return handle

    def inspect(self, handle: str) -> dict:
        return self._load()["handles"].get(handle, {"status": "gone"})

    def send_answer(self, handle: str, decision: str) -> None:
        state = self._load()
        state["handles"].setdefault(handle, {})["last_answer"] = decision
        self._save(state)

    def cancel(self, handle: str) -> None:
        state = self._load()
        if handle in state["handles"]:
            state["handles"][handle]["status"] = "cancelled"
            self._save(state)

    def collect(self, handle: str) -> dict:
        status = self.inspect(handle).get("status", "gone")
        outcome = {"running": "unknown", "cancelled": "permanent_failure",
                   "finished": "completed"}.get(status, "unknown")
        return {"outcome": outcome, "handle": handle}

    def probe(self, attempt_id: str) -> str:
        """Reconciliation evidence: 'launched', 'never' or 'unknown'."""
        for h in self._load()["handles"].values():
            if h.get("attempt_id") == attempt_id:
                return "launched"
        return "never" if os.path.exists(self.state_path) else "unknown"

    def handle_for(self, attempt_id: str):
        for handle, h in self._load()["handles"].items():
            if h.get("attempt_id") == attempt_id:
                return handle
        return None

    # -- persistence ---------------------------------------------------------
    def _load(self) -> dict:
        try:
            with open(self.state_path) as f:
                return json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            return {"handles": {}}

    def _save(self, state: dict) -> None:
        os.makedirs(os.path.dirname(self.state_path) or ".", exist_ok=True)
        fd, tmp = tempfile.mkstemp(
            dir=os.path.dirname(self.state_path) or ".",
            prefix=os.path.basename(self.state_path) + ".",
            suffix=".tmp")
        with os.fdopen(fd, "w") as f:
            json.dump(state, f)
        os.replace(tmp, self.state_path)


class LocalRunner:
    """Runs an enrolled localhost CLI (backend 'local'). The account's
    `launcher` is an argv template; `{packet}` inside an argument is
    replaced by a short prompt, and the full packet JSON is always passed
    as SCOPEPILOT_PACKET. Pids are tracked on disk for reconciliation."""

    name = "local"

    def __init__(self, state_path: str):
        self.state_path = state_path

    def _prompt(self, packet: dict) -> str:
        return (f"Task {packet.get('task_id', '?')} "
                f"r{packet.get('task_revision', '?')}: implement the task "
                f"contract. Base {packet.get('base_sha')}. Allowed paths: "
                f"{packet.get('allowed_paths')}. Reply with the candidate "
                f"git SHA and a worker report.")

    def start(self, packet: dict) -> str:
        launcher = packet.get("launcher")
        if not launcher:
            raise RuntimeError("account has no launcher configured")
        prompt = self._prompt(packet)
        argv = []
        packet_file = None
        if "{packet_file}" in launcher:
            fd, packet_file = tempfile.mkstemp(
                dir=os.path.dirname(self.state_path) or ".",
                prefix="packet-", suffix=".json", text=True)
            with os.fdopen(fd, "w") as f:
                f.write(json.dumps({"prompt": prompt, "packet": packet}))
        for arg in shlex.split(launcher):
            argv.append(arg.replace("{packet}", prompt)
                        .replace("{packet_file}", packet_file or ""))
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
               "HOME": os.environ.get("HOME", "/tmp"),
               "TERM": os.environ.get("TERM", "xterm"),
               "SCOPEPILOT_PACKET": json.dumps(packet)}
        proc = subprocess.Popen(
            argv, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        handle = f"local-{packet['attempt_id']}"
        state = self._load()
        state["handles"][handle] = {
            "attempt_id": packet["attempt_id"], "pid": proc.pid,
            "status": "running"}
        self._save(state)
        return handle

    def _alive(self, pid):
        return _pid_alive(pid)

    def inspect(self, handle: str) -> dict:
        h = self._load()["handles"].get(handle)
        if not h:
            return {"status": "gone"}
        return {"status": "running" if self._alive(h["pid"]) else "exited",
                "pid": h["pid"]}

    def send_answer(self, handle: str, decision: str) -> None:
        state = self._load()
        state["handles"].setdefault(handle, {})["last_answer"] = decision
        self._save(state)

    def cancel(self, handle: str) -> None:
        state = self._load()
        h = state["handles"].get(handle)
        if h and self._alive(h["pid"]):
            os.kill(h["pid"], signal.SIGTERM)
            h["status"] = "cancelled"
            self._save(state)

    def collect(self, handle: str) -> dict:
        info = self.inspect(handle)
        outcome = {"running": "unknown", "exited": "completed",
                   "gone": "unknown"}.get(info["status"], "unknown")
        return {"outcome": outcome, "handle": handle}

    def probe(self, attempt_id: str) -> str:
        if not os.path.exists(self.state_path):
            return "unknown"
        for h in self._load()["handles"].values():
            if h.get("attempt_id") == attempt_id:
                return "launched"
        return "never"

    def handle_for(self, attempt_id: str):
        for handle, h in self._load()["handles"].items():
            if h.get("attempt_id") == attempt_id:
                return handle
        return None

    _load = FakeRunner._load
    _save = FakeRunner._save


ACPX_VERSION = "0.23.0"
ACPX_AGENT = "opencode"
_ATTEMPT_REF_PREFIX = "refs/scopepilot/attempts/"
_IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_ENV_SECRET = re.compile(r"KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL|AUTH", re.I)
# Names the constructed environment owns outright; extra_env may never
# override them even when env_allowlisted (F2).
_ENV_PROTECTED = {"PATH", "HOME", "TERM", "LANG", "SCOPEPILOT_PACKET"}

# The ONLY allowlist a worker environment may draw from (F2): the fixed
# ScopePilot-owned TRUSTED_ENV minus the names the runner itself owns.
# Caller-supplied env_allowlist/extra_env cannot extend it — any name
# outside this set is refused outright.
ALLOWED_EXTRA_ENV = sandbox.TRUSTED_ENV - _ENV_PROTECTED

# tolerant NDJSON evidence markers (§6.2: don't trust undocumented fields)
_STATUS_KEYS = {"status", "outcome", "result", "stopreason", "stop_reason"}
_DONE_WORDS = {"end_turn", "completed", "complete", "done", "finished",
               "success", "succeeded"}
_CANCEL_WORDS = {"cancelled", "canceled"}
_DECISION_SUB = ("request_permission", "needs_decision",
                 "decision_required", "request_decision",
                 "awaiting_decision")
_TRANSIENT_SUB = ("rate limit", "rate-limit", "ratelimit", "http 429",
                  " 429", "overloaded", "temporar", "timed out", "timeout",
                  "unavailable", "econnreset", "connection reset")
_PERMANENT_SUB = ("unauthorized", "forbidden", "permission denied",
                  "invalid api key", "invalid_api_key",
                  "authentication failed", "authentication",
                  "unauthenticated", "auth failed", "not installed",
                  "unsupported")
_MARKER_KEYS = _STATUS_KEYS | {"method", "type", "sessionupdate",
                               "error", "kind", "code", "reason",
                               "detail", "message", "level"}

# Output sanitization vocabulary (F6/A4): provider output is untrusted,
# so persistence keeps ONLY recognized protocol/classification tokens.
# An arbitrary unlabelled secret (e.g. an all-letter CANARYSECRETVALUE)
# cannot be told apart from prose by regex — instead of guessing at
# secret shapes, everything that is not a known-safe token or a
# classification phrase is replaced with "<redacted>" before it is
# written to disk or returned as detail.
_SAFE_EXACT_TOKENS = _DONE_WORDS | _CANCEL_WORDS | {
    "error", "null", "none", "false", "0", "1", "idle",
    "agent_message_chunk", "session/update",
    "session/request_permission", "perm-1"}
_CLASS_SUBS = _DECISION_SUB + _TRANSIENT_SUB + _PERMANENT_SUB
# JSON object keys get their own allowlist (M1C-ACPX-F2): the marker
# vocabulary the classifier walks (_MARKER_KEYS) plus the structural
# fields that carry it. A provider secret smuggled into a key position
# is replaced by "<redacted>" like any other unrecognized string —
# blanket key redaction is not an option because _read_events ->
# _marker_strings needs the protocol keys to classify at all.
_SAFE_JSON_KEYS = _MARKER_KEYS | {
    "result", "params", "update", "id", "sessionid", "session_id",
    "stopreason", "stop_reason", "sessionupdate", "session_update"}


def _matched_subs(low):
    """Classification substrings present in `low`, consumed longest-
    first so a phrase (e.g. "authentication failed") wins over a
    substring it contains. Returns (matched, remainder-with-matches-
    blanked) — a remainder with no alphanumerics means the string is
    nothing but classification phrases and separators."""
    matched, rem = [], low
    for sub in _CLASS_SUBS:
        if sub in rem:
            matched.append(sub)
            rem = rem.replace(sub, " ")
    return matched, rem


def _sanitize_value(v):
    """Sanitize one parsed-JSON value for persistence: safe exact
    tokens and pure classification phrases survive; every other string
    is replaced by the matched phrases plus <redacted> (or bare
    <redacted>). Dict keys are allowlisted to the protocol marker
    vocabulary — a secret smuggled into a key position is redacted
    like any other unrecognized string (M1C-ACPX-F2)."""
    if isinstance(v, str):
        if v.strip().lower() in _SAFE_EXACT_TOKENS:
            return v
        matched, rem = _matched_subs(v.lower())
        if matched:
            if any(c.isalnum() for c in rem):
                return " ".join(matched) + " <redacted>"
            return v
        return "<redacted>"
    if isinstance(v, dict):
        return {(k if str(k).strip().lower() in _SAFE_JSON_KEYS
                 else "<redacted>"): _sanitize_value(x)
                for k, x in v.items()}
    if isinstance(v, list):
        return [_sanitize_value(x) for x in v]
    return v


def _sanitize_event_line(line):
    """One provider stdout line -> what may persist in events.ndjson.
    Valid JSON is sanitized value-by-value and re-serialized; anything
    else becomes a fixed marker (zero raw characters reach disk while
    still counting as malformed evidence for _read_events)."""
    try:
        return json.dumps(_sanitize_value(json.loads(line)))
    except (json.JSONDecodeError, ValueError):
        return "<redacted-malformed-line>"


def _sanitize_err_line(line):
    """One provider stderr line -> what may persist in stderr.log."""
    matched, _ = _matched_subs(line.lower())
    return (" ".join(matched) + " " if matched else "") + "<redacted>"


def _redact(text):
    """Token-level scrub for returned detail and ad-hoc text: keep
    only tokens that are safe exact words or fragments of the
    classification vocabulary; every other token becomes <redacted>."""
    out = []
    for tok in text.split():
        low = tok.strip("\"'`.,;:()[]{}<>").lower()
        if low in _SAFE_EXACT_TOKENS or any(low and low in sub
                                            for sub in _CLASS_SUBS):
            out.append(tok)
            continue
        matched, rem = _matched_subs(low)
        if matched:
            out.append(tok if not any(c.isalnum() for c in rem)
                       else " ".join(matched) + " <redacted>")
        else:
            out.append("<redacted>")
    return " ".join(out)


def _marker_strings(node, _depth=0):
    """Yield (key, value) pairs for recognized marker fields anywhere in a
    parsed event object. Keys lowercased, values str()."""
    if _depth > 8:
        return
    if isinstance(node, dict):
        for k, v in node.items():
            kl = str(k).lower()
            # an explicit "error" member is failure evidence even when
            # its value is a nested object with unrecognized text (F1)
            if kl == "error" and v and \
                    str(v).lower() not in ("null", "none", "false"):
                yield "error", "1"
            if kl in _MARKER_KEYS and isinstance(v, (str, int, float)):
                yield kl, str(v).lower()
            elif isinstance(v, (dict, list)):
                yield from _marker_strings(v, _depth + 1)
    elif isinstance(node, list):
        for v in node:
            yield from _marker_strings(v, _depth + 1)


def _classify_events(events, malformed=0, exit_code=None):
    """§6.4: exit code is only an observation; classify on structured
    evidence. Explicit failure/decision markers outrank a claimed
    completion, and `completed` requires a clean stream — an explicit
    error object, malformed lines or a nonzero exit veto it (F1);
    ambiguous evidence degrades to unknown instead of reporting success.
    Returns (outcome, detail)."""
    done = cancelled = decision = transient = permanent = error = False
    detail = ""
    for ev in events:
        for key, val in _marker_strings(ev):
            if (key == "error"
                    and val not in ("0", "false", "null", "none", "{}")
                    or key in ("type", "kind", "level", "code",
                               "severity") and val == "error"):
                error = True
            if key in _STATUS_KEYS and val in _DONE_WORDS:
                done = True
            elif key in _STATUS_KEYS and val in _CANCEL_WORDS:
                cancelled = True
            for sub in _DECISION_SUB:
                if sub in val:
                    decision = True
                    detail = detail or f"{key}={_redact(val[:160])}"
            for sub in _TRANSIENT_SUB:
                if sub in val:
                    transient = True
                    detail = detail or f"{key}={_redact(val[:160])}"
            for sub in _PERMANENT_SUB:
                if sub in val:
                    permanent = True
                    detail = detail or f"{key}={_redact(val[:160])}"
    if cancelled or permanent:
        return "permanent_failure", detail
    if decision:
        return "needs_decision", detail
    if transient:
        return "retryable_failure", detail
    if (done and not malformed and not error
            and exit_code in (None, 0)):
        return "completed", detail
    return "unknown", detail


# Detached supervisor shim (F1/F6/A4): start() spawns this instead of
# the bare bwrap child. It owns the child's stdout/stderr pipes, so a
# coordinator that dies mid-attempt cannot SIGPIPE the worker, and it
# sanitizes every line in memory BEFORE it reaches events.ndjson /
# stderr.log (raw provider output — including unlabelled secrets —
# never touches disk). It also survives coordinator death (SIGHUP
# ignored, own session), gives its bwrap child PR_SET_PDEATHSIG so a
# dead supervisor still takes the sandboxed process with it, forwards
# SIGTERM/SIGINT for verified cancel, syncs the in-sandbox fake-capture
# dir back to the test host dir, and durably records the child's exit
# code so a reconstructed runner can classify after a crash.
_HARVESTER_SCRIPT = r"""
import ctypes, json, os, shutil, signal, subprocess, sys, threading, time
signal.signal(signal.SIGHUP, signal.SIG_IGN)
os.umask(0o077)
(attempt_dir, log_path, err_path,
 cap_inbox, cap_host) = sys.argv[1:6]
argv = json.loads(sys.argv[6])
SUBS = json.loads(sys.argv[7])
SAFE = set(json.loads(sys.argv[8]))
KEYS = set(json.loads(sys.argv[9]))

def matched_subs(low):
    matched, rem = [], low
    for sub in SUBS:
        if sub in rem:
            matched.append(sub)
            rem = rem.replace(sub, " ")
    return matched, rem

def sanitize(v):
    if isinstance(v, str):
        if v.strip().lower() in SAFE:
            return v
        matched, rem = matched_subs(v.lower())
        if matched:
            if any(c.isalnum() for c in rem):
                return " ".join(matched) + " <redacted>"
            return v
        return "<redacted>"
    if isinstance(v, dict):
        return {(k if str(k).strip().lower() in KEYS
                 else "<redacted>"): sanitize(x)
                for k, x in v.items()}
    if isinstance(v, list):
        return [sanitize(x) for x in v]
    return v

def sync_cap():
    if not (cap_inbox and cap_host):
        return
    try:
        names = os.listdir(cap_inbox)
    except OSError:
        return
    try:
        os.makedirs(cap_host, exist_ok=True)
    except OSError:
        pass
    for n in names:
        s = os.path.join(cap_inbox, n)
        d = os.path.join(cap_host, n)
        try:
            if not os.path.isfile(s):
                continue
            os.chmod(s, 0o600)
            if (not os.path.exists(d)
                    or os.path.getsize(s) != os.path.getsize(d)
                    or int(os.path.getmtime(s)) != int(os.path.getmtime(d))):
                shutil.copy2(s, d)
        except OSError:
            pass

def pdeath():
    try:
        ctypes.CDLL("libc.so.6").prctl(1, 9)   # PR_SET_PDEATHSIG, SIGKILL
    except Exception:
        pass

proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        preexec_fn=pdeath)

def fwd(sig, frame):
    try:
        proc.send_signal(sig)
    except Exception:
        pass
signal.signal(signal.SIGTERM, fwd)
signal.signal(signal.SIGINT, fwd)

def drain_stdout():
    with open(log_path, "a") as f:
        for raw in iter(proc.stdout.readline, b""):
            line = raw.decode("utf-8", "replace").strip()
            if not line:
                continue
            try:
                f.write(json.dumps(sanitize(json.loads(line))) + "\n")
            except Exception:
                f.write("<redacted-malformed-line>\n")
            f.flush()

def drain_stderr():
    with open(err_path, "a") as f:
        for raw in iter(proc.stderr.readline, b""):
            low = raw.decode("utf-8", "replace").lower()
            matched, _ = matched_subs(low)
            f.write((" ".join(matched) + " " if matched else "")
                    + "<redacted>\n")
            f.flush()

t1 = threading.Thread(target=drain_stdout, daemon=True)
t2 = threading.Thread(target=drain_stderr, daemon=True)
t1.start(); t2.start()
while proc.poll() is None:
    sync_cap()
    time.sleep(0.1)
rc = proc.wait()
t1.join(); t2.join()
sync_cap()
tmp = os.path.join(attempt_dir, ".exit_code.tmp")
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    f.write(str(rc))
os.replace(tmp, os.path.join(attempt_dir, "exit_code"))
if rc < 0:
    signal.signal(-rc, signal.SIG_DFL)
    os.kill(os.getpid(), -rc)
sys.exit(rc)
"""

_PATH_LOCK = threading.Lock()


class AcpxRunner:
    """Unattended backend (§6.2). Every worker process — the acpx
    launch and its send_answer/cancel follow-ups — runs inside the
    D-12 bubblewrap sandbox (sandbox.sandbox_argv): uid 1500, only the
    attempt worktree and inbox bound read-write, a private per-attempt
    HOME at <inbox>/home seeded from the account's coordinator-side
    profile, and an environment drawn only from the fixed TRUSTED_ENV
    allowlist. start() spawns a detached supervisor that sanitizes
    provider output before it touches disk and records the child's
    exit code durably, so inspect/collect/probe keep working after a
    coordinator restart."""

    name = "acpx"

    def __init__(self, profile_dir: str, *, acpx_path=None,
                 agent=ACPX_AGENT, extra_env=None, env_allowlist=None,
                 term_grace=5.0, cancel_timeout=10.0,
                 answer_timeout=120.0, version_timeout=15.0):
        self.profile_dir = profile_dir
        self.state_path = os.path.join(profile_dir, "handles.json")
        self._lock_path = os.path.join(profile_dir, "handles.lock")
        self.acpx_path = acpx_path
        self.agent = agent
        self.extra_env = dict(extra_env or {})
        # env_allowlist is kept only for signature compatibility: it can
        # no longer authorize anything. The child environment is gated
        # solely by the fixed ScopePilot-owned ALLOWED_EXTRA_ENV (F2);
        # any other name here or in extra_env is refused at launch.
        self.env_allowlist = frozenset(env_allowlist or ())
        self.term_grace = term_grace
        self.cancel_timeout = cancel_timeout
        self.answer_timeout = answer_timeout
        self.version_timeout = version_timeout
        self._procs = {}

    # -- validation --------------------------------------------------------
    @staticmethod
    def _require_ident(value, field):
        if not isinstance(value, str) or not _IDENT.match(value):
            raise RuntimeError(
                f"acpx packet: {field} must be an identifier matching "
                f"{_IDENT.pattern} (got {value!r})")
        return value

    def _env(self, home, inbox=None):
        """Explicitly constructed environment — never copies os.environ.
        Every name must live in the fixed ScopePilot-owned
        ALLOWED_EXTRA_ENV (F2): names the caller self-authorized via
        env_allowlist are refused exactly like names never granted.
        With `inbox`, an ACPX_FAKE_CAPTURE pointing outside the bound
        inbox is remapped to <inbox>/.acpx-capture so the test double
        can write inside the sandbox (synced back by the supervisor)."""
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": home,
            "TERM": os.environ.get("TERM", "xterm"),
            "LANG": os.environ.get("LANG", "C.UTF-8"),
        }
        bad = [k for k in set(self.env_allowlist) | set(self.extra_env)
               if (not _ENV_NAME.match(str(k))
                   or _ENV_SECRET.search(str(k))
                   or k not in ALLOWED_EXTRA_ENV)]
        if bad:
            raise RuntimeError(
                f"acpx extra_env: refusing disallowed variable "
                f"{sorted(bad)!r} (the environment allowlist is a "
                f"fixed ScopePilot-owned set — callers cannot extend "
                f"it)")
        for k, v in self.extra_env.items():
            env[k] = str(v)
        if inbox and "ACPX_FAKE_CAPTURE" in env:
            host_cap = env["ACPX_FAKE_CAPTURE"]
            if not os.path.realpath(host_cap).startswith(
                    os.path.realpath(inbox) + os.sep):
                cap = os.path.join(inbox, ".acpx-capture")
                os.makedirs(cap, exist_ok=True)
                os.chmod(cap, 0o700)
                env["ACPX_FAKE_CAPTURE"] = cap
        return env

    def _acpx(self):
        path = self.acpx_path or shutil.which("acpx")
        if not path:
            raise RuntimeError("acpx binary not found on PATH; the pinned "
                               f"version {ACPX_VERSION} is not enrolled")
        return path

    def _check_version(self, home):
        acpx = self._acpx()
        try:
            out = subprocess.run(
                [acpx, "--version"], env=self._env(home),
                stdin=subprocess.DEVNULL, capture_output=True, text=True,
                timeout=self.version_timeout).stdout.strip()
        except FileNotFoundError:
            raise RuntimeError(f"acpx binary not found: {acpx}")
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"acpx --version timed out: {acpx}")
        if out != ACPX_VERSION:
            raise RuntimeError(
                f"acpx version mismatch: expected pinned {ACPX_VERSION}, "
                f"{acpx} reports {out!r}")

    # -- runner contract ---------------------------------------------------
    def start(self, packet: dict) -> str:
        missing = [k for k in ("attempt_id", "account_id", "cwd", "prompt")
                   if not packet.get(k)]
        if missing:
            raise RuntimeError(
                f"acpx packet missing required isolation fields: "
                f"{', '.join(missing)} (refusing to share HOME/cwd)")
        attempt_id = self._require_ident(packet["attempt_id"],
                                         "attempt_id")
        account_id = self._require_ident(packet["account_id"],
                                         "account_id")
        cwd = packet["cwd"]
        if not isinstance(cwd, str) or not os.path.isabs(cwd):
            raise RuntimeError(f"acpx packet: cwd must be absolute, "
                               f"got {cwd!r}")
        cwd = os.path.realpath(cwd)
        if not os.path.isdir(cwd):
            raise RuntimeError(f"acpx packet: cwd is not a directory: {cwd}")
        cref = packet.get("candidate_ref") or \
            f"{_ATTEMPT_REF_PREFIX}{attempt_id}/candidate"
        cref_prefix = f"{_ATTEMPT_REF_PREFIX}{attempt_id}/"
        if not (cref.startswith(cref_prefix)
                and all(_IDENT.match(p) for p in
                        cref[len(cref_prefix):].split("/"))):
            raise RuntimeError(
                f"acpx packet: candidate_ref must be attempt-scoped "
                f"beneath {cref_prefix}*, got {cref!r}")
        session = f"sp-{account_id}-{attempt_id}"

        account_dir = os.path.join(self.profile_dir, account_id)
        profile_home = os.path.join(account_dir, "home")
        attempts_dir = os.path.join(account_dir, "attempts")
        attempt_dir = os.path.join(attempts_dir, attempt_id)
        for d in (self.profile_dir, account_dir, profile_home,
                  attempts_dir, attempt_dir):
            os.makedirs(d, exist_ok=True)
            os.chmod(d, 0o700)

        try:
            inbox = self._resolve_inbox(packet, cwd, attempt_dir,
                                        attempt_id)
            # the sandbox requires HOME to be a proper subdirectory of
            # the bound inbox; it persists on the host for the attempt
            home = os.path.join(inbox, "home")
            # files the child opens BY PATH must live under inbox or
            # the worktree — prompt/answer go in <inbox>/attempt
            child_dir = os.path.join(inbox, "attempt")
            for d in (home, child_dir):
                os.makedirs(d, exist_ok=True)
                os.chmod(d, 0o700)
            self._seed_profile(profile_home, home)
            self._check_version(home)

            prompt_file = os.path.join(child_dir, "prompt.txt")
            self._write_private(prompt_file, str(packet["prompt"]))
            self._write_private(os.path.join(attempt_dir, "prompt.txt"),
                                str(packet["prompt"]))
            wire = dict(packet, acpx_session=session, acpx_home=home,
                        candidate_ref=cref)
            self._write_private(os.path.join(attempt_dir, "packet.json"),
                                json.dumps(wire, indent=2))
            log_path = os.path.join(attempt_dir, "events.ndjson")
            err_path = os.path.join(attempt_dir, "stderr.log")
            self._write_private(log_path, "")
            self._write_private(err_path, "")
            env = self._env(home, inbox=inbox)
            env["SCOPEPILOT_PACKET"] = json.dumps(wire)

            child_argv = [os.path.realpath(self._acpx()),
                          "--format", "json", "--cwd", cwd]
            if packet.get("model"):
                child_argv += ["--model", str(packet["model"])]
            child_argv += [self.agent, "prompt", "-s", session,
                           "-f", prompt_file]
            argv = self._sandboxed(cwd, inbox, env, child_argv)

            # launch acknowledgement on disk BEFORE the spawn: probe()
            # treats a surviving attempt dir as ambiguous evidence and
            # can never report 'never' for it (INTEG-F4)
            self._write_private(
                os.path.join(attempt_dir, "launching"),
                json.dumps({"attempt_id": attempt_id,
                            "account_id": account_id,
                            "session": session, "cwd": cwd,
                            "inbox": inbox}))

            cap_inbox = env.get("ACPX_FAKE_CAPTURE", "")
            cap_host = str(self.extra_env.get("ACPX_FAKE_CAPTURE") or "")
            if cap_host == cap_inbox:
                cap_inbox = cap_host = ""
            sup_err = os.path.join(attempt_dir, "supervisor.err")
            self._write_private(sup_err, "")
            sup = [sys.executable, "-c", _HARVESTER_SCRIPT,
                   attempt_dir, log_path, err_path,
                   cap_inbox, cap_host,
                   json.dumps(argv), json.dumps(list(_CLASS_SUBS)),
                   json.dumps(sorted(_SAFE_EXACT_TOKENS)),
                   json.dumps(sorted(_SAFE_JSON_KEYS))]
            with open(sup_err, "ab") as sef:
                proc = subprocess.Popen(
                    sup, stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=sef,
                    start_new_session=True, close_fds=True)
        except Exception:
            # nothing spawned (or spawn failed) — no attempt dir may
            # survive to look like a live launch to probe()
            shutil.rmtree(attempt_dir, ignore_errors=True)
            raise

        handle = f"acpx-{attempt_id}"
        self._procs[handle] = proc
        ident = _proc_identity(proc.pid)
        with self._state_lock():
            state = self._load()
            state["handles"][handle] = {
                "attempt_id": attempt_id, "account_id": account_id,
                "pid": proc.pid,
                "proc_identity": list(ident) if ident else None,
                "session": session, "cwd": cwd, "home": home,
                "profile_home": profile_home,
                "inbox": inbox, "child_dir": child_dir,
                "capture_host": cap_host or None,
                "attempt_dir": attempt_dir, "log_path": log_path,
                "err_path": err_path, "candidate_ref": cref,
                "status": "running"}
            self._save(state)
            os.chmod(self.state_path, 0o600)
        return handle

    def send_answer(self, handle: str, decision: str) -> None:
        h = self._load()["handles"].get(handle)
        if not h:
            raise RuntimeError(f"acpx: unknown handle {handle!r}")
        inbox = h.get("inbox")
        if not inbox:
            raise RuntimeError(
                f"acpx: handle {handle!r} predates the sandboxed "
                f"launcher and cannot be driven")
        child_dir = (h.get("child_dir")
                     or os.path.join(inbox, "attempt"))
        answer_file = os.path.join(child_dir, "answer.txt")
        self._write_private(answer_file, decision)
        env = self._env(h["home"], inbox=inbox)
        argv = self._sandboxed(
            h["cwd"], inbox, env,
            [os.path.realpath(self._acpx()), "--format", "json",
             "--cwd", h["cwd"], self.agent, "prompt", "-s",
             h["session"], "-f", answer_file])
        try:
            res = subprocess.run(
                argv, stdin=subprocess.DEVNULL, capture_output=True,
                text=True, errors="replace",
                timeout=self.answer_timeout)
        except subprocess.TimeoutExpired:
            raise RuntimeError(
                f"acpx send_answer timed out for session "
                f"{h['session']}")
        # the follow-up's output is provider output too: sanitize
        # before it is appended, same rules as the supervisor
        with open(h["log_path"], "a", errors="replace") as out:
            for line in (res.stdout or "").splitlines():
                if line.strip():
                    out.write(_sanitize_event_line(line) + "\n")
        with open(h["err_path"], "a", errors="replace") as err:
            for line in (res.stderr or "").splitlines():
                if line.strip():
                    err.write(_sanitize_err_line(line) + "\n")
        self._sync_capture(h)
        if res.returncode != 0:
            raise RuntimeError(
                f"acpx send_answer exited {res.returncode} for session "
                f"{h['session']}")

    def cancel(self, handle: str) -> None:
        with self._state_lock():
            state = self._load()
            h = state["handles"].get(handle)
            if not h:
                return
            # Cooperative cancel is only a request (§6.2); termination
            # of the owned child is verified separately below.
            try:
                inbox = h.get("inbox")
                if inbox:
                    env = self._env(h["home"], inbox=inbox)
                    subprocess.run(
                        self._sandboxed(
                            h["cwd"], inbox, env,
                            [os.path.realpath(self._acpx()),
                             "--format", "json", "--cwd", h["cwd"],
                             self.agent, "cancel", "-s",
                             h["session"]]),
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=self.cancel_timeout)
                    self._sync_capture(h)
            except Exception:
                pass
            proc = self._procs.get(handle)
            if proc is not None:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=self.term_grace)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=self.term_grace)
                dead = proc.poll() is not None
            else:
                dead = self._terminate_pid(h["pid"],
                                           h.get("proc_identity"))
            if not dead:
                h["status"] = "unknown"
                self._save(state)
                raise RuntimeError(
                    f"acpx: could not verify termination of pid "
                    f"{h['pid']}")
            h["status"] = "cancelled"
            self._save(state)
            os.chmod(self.state_path, 0o600)

    def inspect(self, handle: str) -> dict:
        h = self._load()["handles"].get(handle)
        if not h:
            return {"status": "gone"}
        self._sync_capture(h)
        if h.get("status") == "cancelled":
            status = "cancelled"
        elif self._alive(handle, h):
            status = "running"
        else:
            status = "exited"
        return {"status": status, "pid": h["pid"],
                "session": h["session"], "cwd": h["cwd"],
                "account_id": h["account_id"]}

    def collect(self, handle: str) -> dict:
        h = self._load()["handles"].get(handle)
        if not h:
            return {"outcome": "unknown", "handle": handle,
                    "status": "gone"}
        self._sync_capture(h)
        proc = self._procs.get(handle)
        rc = proc.poll() if proc is not None else None
        if self._alive(handle, h):
            return {"outcome": "unknown", "handle": handle,
                    "status": "running", "pid": h["pid"]}
        # the supervisor durably recorded the child's exit code — a
        # reconstructed runner after coordinator death recovers it here
        # instead of classifying on rc=None (F1)
        if rc is None:
            try:
                with open(os.path.join(h["attempt_dir"], "exit_code")
                          ) as f:
                    rc = int(f.read().strip())
            except (OSError, ValueError):
                rc = None
        # provider output was sanitized by the supervisor before it
        # ever reached these files; classify on the recovered evidence
        if h.get("status") == "cancelled":
            return {"outcome": "permanent_failure", "handle": handle,
                    "status": "cancelled", "pid": h["pid"]}
        events, malformed = self._read_events(h["log_path"])
        outcome, detail = _classify_events(
            events, malformed, exit_code=rc if rc is not None else -1)
        return {"outcome": outcome, "handle": handle, "status": "exited",
                "pid": h["pid"], "exit_code": rc,
                "events": len(events), "malformed_events": malformed,
                "detail": detail}

    def probe(self, attempt_id: str) -> str:
        """Reconciliation evidence: 'launched', 'never' or 'unknown'.
        A handle record proves a launch; an attempt dir left on disk by
        a start that died after spawn (or before handles.json could be
        saved) is ambiguous evidence — 'unknown', never 'never'
        (INTEG-F4)."""
        for h in self._load()["handles"].values():
            if h.get("attempt_id") == attempt_id:
                if h.get("status") in ("running", "exited", "cancelled"):
                    return "launched"
                return "unknown"
        if glob.glob(os.path.join(self.profile_dir, "*", "attempts",
                                  attempt_id)):
            return "unknown"
        return "never" if os.path.exists(self.state_path) else "unknown"

    def handle_for(self, attempt_id: str):
        for handle, h in self._load()["handles"].items():
            if h.get("attempt_id") == attempt_id:
                return handle
        return None

    # -- internals ---------------------------------------------------------
    @contextlib.contextmanager
    def _state_lock(self):
        """Serializes load-modify-save on handles.json so concurrent
        runners sharing one profile_dir cannot lose or corrupt each
        other's records."""
        os.makedirs(self.profile_dir, exist_ok=True)
        with open(self._lock_path, "a") as f:
            os.chmod(self._lock_path, 0o600)
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)

    def _alive(self, handle, h):
        proc = self._procs.get(handle)
        if proc is not None:
            return proc.poll() is None
        verdict = _owned_pid(h.get("pid"), h.get("proc_identity"))
        if verdict == "ours":
            return True
        if verdict == "gone":
            return False
        return _pid_alive(h.get("pid"))     # legacy state: best effort

    def _terminate_pid(self, pid, identity=None) -> bool:
        """SIGTERM → grace → SIGKILL → verify. Signals only while the
        live pid still matches the recorded (boot_id, starttime); a pid
        that cannot be proven ours is never signalled. Returns True iff
        the original child is dead."""
        for sig in (signal.SIGTERM, signal.SIGKILL):
            verdict = _owned_pid(pid, identity)
            if verdict == "gone":
                return True
            if verdict != "ours":
                return False            # unverifiable: never signal
            try:
                os.kill(pid, sig)
            except (ProcessLookupError, PermissionError):
                pass
            deadline = time.monotonic() + self.term_grace
            while time.monotonic() < deadline:
                verdict = _owned_pid(pid, identity)
                if verdict != "ours":
                    return verdict == "gone"
                time.sleep(0.05)
        return _owned_pid(pid, identity) == "gone"

    def _resolve_inbox(self, packet, cwd, attempt_dir, attempt_id):
        """The attempt's rw inbox (§7.2): packet['inbox'] when given,
        else the worktree's existing local push URL, else the
        conventional <data>/inbox/<attempt>.git, else a fresh per-
        attempt dir. Always returns an existing realpath directory."""
        inbox = packet.get("inbox")
        if not inbox:
            try:
                out = subprocess.run(
                    ["git", "-C", cwd, "remote", "get-url", "--push",
                     "origin"],
                    stdin=subprocess.DEVNULL, capture_output=True,
                    text=True, timeout=10)
                url = out.stdout.strip()
                if url.startswith("file://"):
                    url = url[7:]
                if out.returncode == 0 and url and os.path.isdir(url):
                    inbox = url
            except (OSError, subprocess.SubprocessError):
                pass
        if not inbox:
            candidate = os.path.realpath(os.path.join(
                os.path.dirname(cwd), os.pardir, "inbox",
                f"{attempt_id}.git"))
            inbox = (candidate if os.path.isdir(candidate)
                     else os.path.join(attempt_dir, "inbox"))
        os.makedirs(inbox, exist_ok=True)
        os.chmod(inbox, 0o700)
        return os.path.realpath(inbox)

    @staticmethod
    def _seed_profile(profile_home, home):
        """Seed the account's coordinator-side profile into the
        per-attempt sandbox HOME. symlinks=True keeps links as links —
        nothing external is dereferenced into the sandbox."""
        if os.path.isdir(profile_home):
            shutil.copytree(profile_home, home, symlinks=True,
                            dirs_exist_ok=True)

    def _sandboxed(self, cwd, inbox, env, child_argv):
        """sandbox_argv(worktree, inbox, env) + child_argv (D-12).
        With a custom acpx_path (test doubles), its directory is
        temporarily put first on the coordinator PATH so the pinned-
        toolchain resolution binds that dir read-only inside the
        sandbox — the only way a test acpx outside the trusted roots
        can exist within the namespace."""
        if not self.acpx_path:
            return sandbox.sandbox_argv(cwd, inbox, env) + child_argv
        bind_dir = os.path.dirname(os.path.realpath(self.acpx_path))
        with _PATH_LOCK:
            old_path = os.environ.get("PATH")
            os.environ["PATH"] = (bind_dir + os.pathsep
                                  + (old_path or ""))
            try:
                return (sandbox.sandbox_argv(cwd, inbox, env)
                        + child_argv)
            finally:
                if old_path is None:
                    os.environ.pop("PATH", None)
                else:
                    os.environ["PATH"] = old_path

    @staticmethod
    def _sync_capture(h):
        """Mirror the in-sandbox fake-capture dir back to the host dir
        the test passed as ACPX_FAKE_CAPTURE (when it pointed outside
        the inbox), so capture.glob() works seamlessly."""
        dst = h.get("capture_host")
        if not dst:
            return
        src = os.path.join(h.get("inbox") or "", ".acpx-capture")
        try:
            names = os.listdir(src)
        except OSError:
            return
        try:
            os.makedirs(dst, exist_ok=True)
        except OSError:
            return
        for n in names:
            s, d = os.path.join(src, n), os.path.join(dst, n)
            try:
                if not os.path.isfile(s):
                    continue
                os.chmod(s, 0o600)
                if (not os.path.exists(d)
                        or os.path.getsize(s) != os.path.getsize(d)
                        or int(os.path.getmtime(s))
                        != int(os.path.getmtime(d))):
                    shutil.copy2(s, d)
            except OSError:
                pass

    @staticmethod
    def _write_private(path, text):
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, 0o600)

    @staticmethod
    def _read_events(path):
        events, malformed = [], 0
        try:
            with open(path, errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        events.append(json.loads(line))
                    except json.JSONDecodeError:
                        malformed += 1
        except FileNotFoundError:
            pass
        return events, malformed

    _load = FakeRunner._load
    _save = FakeRunner._save


RUNNERS = {"fake": FakeRunner, "acpx": AcpxRunner, "local": LocalRunner}
