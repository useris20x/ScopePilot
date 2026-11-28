import contextlib
import fcntl
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import tempfile
import time
from typing import Protocol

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
                  "invalid api key", "invalid_api_key", "authentication",
                  "unauthenticated", "auth failed", "not installed",
                  "unsupported")
_MARKER_KEYS = _STATUS_KEYS | {"method", "type", "sessionupdate",
                               "error", "kind", "code", "reason",
                               "detail", "message", "level"}

# secret scrub for provider output before it reaches logs or collect()
# detail (§6.2: logs stay redaction-safe). The keyed/prefix patterns
# cover labelled secrets; _RE_GENERIC_SECRET is the safe boundary for
# arbitrary unlabelled provider output (F6): generated credentials mix
# letters and digits in one long token while natural language does not.
# Structural characters are excluded from the token so JSON envelopes
# are never mangled — a scrubbed NDJSON line must stay parseable.
_RE_SECRET_KV = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?key|secret|token|password|passwd|"
    r"authorization|credential|client[_-]?secret|refresh[_-]?token)"
    r"([\w\"'.-]*\s*[:=]\s*[\"']?)[^\s\"',}]{4,}")
_RE_SECRET_TOKEN = re.compile(
    r"(?i)\b(?:bearer\s+[a-z0-9._\-+/=]{6,}|"
    r"(?:sk|pk|xox[baprs]|gh[pousr]|glpat|ya29|akia)"
    r"[a-z0-9_\-]{6,})\b")
_RE_GENERIC_TOKEN = re.compile(r"[^\s\"'\\{}\[\],]{12,}")
_RE_LETTER = re.compile(r"[A-Za-z]")
_RE_DIGIT = re.compile(r"\d")


def _redact(text):
    text = _RE_SECRET_TOKEN.sub("<redacted>", text)
    text = _RE_SECRET_KV.sub(r"\1\2<redacted>", text)

    def _generic(m):
        tok = m.group(0)
        if _RE_LETTER.search(tok) and _RE_DIGIT.search(tok):
            return "<redacted>"
        return tok
    return _RE_GENERIC_TOKEN.sub(_generic, text)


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


class AcpxRunner:
    """Unattended backend (§6.2). Spawns the pinned `acpx` CLI with an
    allowlisted environment, a private per-account HOME beneath
    profile_dir, an absolute --cwd and an attempt-specific named session.
    Handle state persists under profile_dir so inspect/collect survive
    runner reconstruction; child pids are tracked for cancel. Child
    output goes straight to private files so it survives coordinator
    death, and is scrubbed in place before it is read."""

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
        # extra_env is gated by an explicit allowlist (F2): only the
        # exact nonsecret names the embedder opted into may reach the
        # child environment. Default is closed.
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

    def _env(self, home):
        """Explicitly constructed allowlist — never copies os.environ."""
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": home,
            "TERM": os.environ.get("TERM", "xterm"),
            "LANG": os.environ.get("LANG", "C.UTF-8"),
        }
        for k, v in self.extra_env.items():
            if (not _ENV_NAME.match(k) or _ENV_SECRET.search(k)
                    or k in _ENV_PROTECTED
                    or k not in self.env_allowlist):
                raise RuntimeError(
                    f"acpx extra_env: refusing disallowed variable "
                    f"{k!r} (must be named in env_allowlist, "
                    f"non-secret and not override the private "
                    f"environment)")
            env[k] = str(v)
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
        home = os.path.join(account_dir, "home")
        attempts_dir = os.path.join(account_dir, "attempts")
        attempt_dir = os.path.join(attempts_dir, attempt_id)
        for d in (self.profile_dir, account_dir, home, attempts_dir,
                  attempt_dir):
            os.makedirs(d, exist_ok=True)
            os.chmod(d, 0o700)

        self._check_version(home)

        prompt_file = os.path.join(attempt_dir, "prompt.txt")
        self._write_private(prompt_file, str(packet["prompt"]))
        wire = dict(packet, acpx_session=session, acpx_home=home,
                    candidate_ref=cref)
        self._write_private(os.path.join(attempt_dir, "packet.json"),
                            json.dumps(wire, indent=2))
        log_path = os.path.join(attempt_dir, "events.ndjson")
        err_path = os.path.join(attempt_dir, "stderr.log")
        env = self._env(home)
        env["SCOPEPILOT_PACKET"] = json.dumps(wire)

        argv = [self._acpx(), "--format", "json", "--cwd", cwd]
        if packet.get("model"):
            argv += ["--model", str(packet["model"])]
        argv += [self.agent, "prompt", "-s", session, "-f", prompt_file]

        self._write_private(log_path, "")
        self._write_private(err_path, "")
        # The child writes straight to its private files — no pipes: a
        # pipe's only reader would be this coordinator, so coordinator
        # death would SIGPIPE the child and destroy its evidence (F9).
        # Output lands raw and is scrubbed in place before any read or
        # classification (see collect/_scrub_file).
        with open(log_path, "ab") as out, open(err_path, "ab") as errf:
            proc = subprocess.Popen(
                argv, env=env, cwd=cwd, stdin=subprocess.DEVNULL,
                stdout=out, stderr=errf)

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
        answer_file = os.path.join(h["attempt_dir"], "answer.txt")
        self._write_private(answer_file, decision)
        try:
            res = subprocess.run(
                [self._acpx(), "--format", "json", "--cwd", h["cwd"],
                 self.agent, "prompt", "-s", h["session"], "-f",
                 answer_file],
                env=self._env(h["home"]), stdin=subprocess.DEVNULL,
                capture_output=True, text=True, errors="replace",
                timeout=self.answer_timeout)
        except subprocess.TimeoutExpired:
            raise RuntimeError(
                f"acpx send_answer timed out for session "
                f"{h['session']}")
        with open(h["log_path"], "a", errors="replace") as out:
            out.write(_redact(res.stdout or ""))
        with open(h["err_path"], "a", errors="replace") as err:
            err.write(_redact(res.stderr or ""))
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
                subprocess.run(
                    [self._acpx(), "--format", "json", "--cwd", h["cwd"],
                     self.agent, "cancel", "-s", h["session"]],
                    env=self._env(h["home"]), stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=self.cancel_timeout)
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
        proc = self._procs.get(handle)
        rc = proc.poll() if proc is not None else None
        if self._alive(handle, h):
            return {"outcome": "unknown", "handle": handle,
                    "status": "running", "pid": h["pid"]}
        # Provider output landed raw (it must survive coordinator
        # death); scrub it in place before it is read or classified.
        self._scrub_file(h["log_path"])
        self._scrub_file(h["err_path"])
        if h.get("status") == "cancelled":
            return {"outcome": "permanent_failure", "handle": handle,
                    "status": "cancelled", "pid": h["pid"]}
        events, malformed = self._read_events(h["log_path"])
        outcome, detail = _classify_events(events, malformed,
                                           exit_code=rc)
        return {"outcome": outcome, "handle": handle, "status": "exited",
                "pid": h["pid"], "exit_code": rc,
                "events": len(events), "malformed_events": malformed,
                "detail": detail}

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

    @staticmethod
    def _scrub_file(path):
        """Redact provider output in place (atomic). The child appends
        raw bytes so evidence survives coordinator death; secrets are
        scrubbed before classification or any read of the log.
        shortcut: raw output may sit in the private 0600 file until the
        first read after exit; upgrade to a redactor filter process if
        on-disk residency must be zero."""
        try:
            with open(path, "rb") as f:
                raw = f.read()
        except FileNotFoundError:
            return
        clean = _redact(raw.decode("utf-8", errors="replace"))
        if clean.encode("utf-8") == raw:
            return
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".",
                                   suffix=".scrub")
        with os.fdopen(fd, "w") as f:
            f.write(clean)
        os.replace(tmp, path)
        os.chmod(path, 0o600)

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
