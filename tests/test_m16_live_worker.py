"""Opt-in real local worker canary (AC-W3, D-201, D-233) and M22 AC-S1 containment tests.

Tier A invariants verified here:
- D-201 mount scope & M16-A1 qualification: host ``/`` is bound read-only (not
  absent); ``/tmp``, ``<data>/repos``, and ``$HOME`` are tmpfs-masked (with
  ``$HOME`` remounted ro); only D-201 ``sandbox_ro`` (``~/.local/bin``) is ro
  and D-201 ``sandbox_rw``, ``cwd``, and ``inbox`` are rw.
- Log & auth secrecy & rate-limit uncertainty (M16-F3): live, W3 integration,
  and AC-S1 paths never open/read worker logs (``<data>/logs/*.log``) or auth
  files (via Python file APIs or subprocesses).
- D-233 + M22-SUBMISSION-SCOPE full single-provider W3 flow (AC-LIVE, AC-S1,
  M22-F1): issues at most ONE provider ``run start`` per invocation with a task
  prompt instructing the provider to push the candidate then remain alive until
  stopped; verifies D-201 mounts and ``sp-att-<attempt>.scope`` while running;
  waits log-free for the candidate ref; fetches via ``-c core.hooksPath=/dev/null``;
  submits via ``attempt submit`` (slots stay held while scope is live); runs
  SHA-bound ``submission verify`` + ``check_results`` check; records a PASS
  ``gate verdict``; then calls ``attempt stop`` on that SAME submitted/approved
  live provider attempt, proving ``sp-att-<attempt>.scope`` empty/gone and all
  tracked PIDs dead BEFORE slot release while preserving submission receipt,
  SHA, verdict, fence, and ``approved`` task status. Early provider exit after
  pushing is treated as an explicit limitation/failure and is never faked.
"""
import builtins
import contextlib
import io
import json
import os
import re
import shlex
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from scopepilot import accounts, gates, gitops, promotion, quota, scheduler, verifier
from scopepilot.cli import main as cli_main
from scopepilot.clock import FakeClock
from scopepilot.db import connect, migrate, tx
from scopepilot.errors import Conflict, FenceError, NotFound
from scopepilot.runners import (
    LOCAL_PROVIDER_DIAG_SCHEMA,
    LocalRunner,
    _LOCAL_DIAG_AUTH,
    _LOCAL_DIAG_OUTCOMES,
    _LOCAL_DIAG_STARTUPS,
    _LOCAL_DIAG_STATES,
    _redact,
    _sanitize_err_line,
)
from helpers import (
    attempt_row,
    exact,
    free_account_slots,
    make_account,
    make_repo,
    make_task,
    task_row,
)
from test_m25_shadow import cutover_project_live, write_empty_teamrun_ledger


CANARY_CHECK = ["python3", "-c",
                "import canary; assert canary.add(2,3)==5 and canary.add(-1,1)==0"]
RATE_LIMIT = re.compile(r"rate[ -]?limit(?:ed|ing)?|too many requests|\b429\b", re.IGNORECASE)

_BWRAP = shutil.which("bwrap")
_SYSTEMD_RUN = shutil.which("systemd-run")
_SYSTEMCTL = shutil.which("systemctl")
_WORKER_PYTHON = "/usr/bin/python3" if os.path.exists("/usr/bin/python3") else sys.executable
_TERMINAL_STATUSES = frozenset({"exited", "cancelled", "stopped"})
_UNIT_KEYS = ("scope_unit", "unit", "unit_name", "systemd_unit", "cgroup_unit")
_CG_KEYS = ("cgroup_path", "cgroup", "cgroup_dir", "scope_cgroup")
_SCOPE_UNIT_RE = re.compile(r"^sp-att-[A-Za-z0-9_.-]+(?:\.scope)?\Z")
_PROVIDER_BINARIES = frozenset({
    "devin", "acpx", "claude", "codex", "opencode", "agy", "copilot", "kiro", "kiro-cli",
})
_LIVE_OUTCOME_SCHEMA = "scopepilot.live-outcome/v1"
_LIVE_OUTCOME_NAME = "live-outcome.json"
_OUTCOME_STAGE_ORDER = ("launch", "candidate", "submission", "check", "verdict", "stop")
_CAPTURE_CLASSIFIER = "capture-time bounded provider stderr"

_W3_TASK_GOAL = (
    "Add canary.py containing def add(a, b) that returns a + b, "
    "and tests/test_canary.py with pytest tests for add. "
    "Only change those two files, commit them, push the candidate ref to origin, "
    "and then remain alive without exiting until the coordinator stops your attempt "
    "(for example, after pushing, run a blocking foreground wait such as `sleep 600` "
    "so your process stays running inside the attempt scope)."
)


def _is_provider_launcher(launcher):
    if not isinstance(launcher, str) or not launcher.strip():
        return False
    try:
        tokens = shlex.split(launcher)
    except ValueError:
        return False
    if not tokens:
        return False
    exe = os.path.basename(tokens[0])
    if exe in _PROVIDER_BINARIES:
        return True
    return False


class _ProviderLaunchBudget:
    """Enforces at most one provider launch per test invocation."""

    def __init__(self, max_launches=1):
        self.max_launches = max_launches
        self.provider_launches = []

    def claim_provider_launch(self, account_id, launcher):
        assert _is_provider_launcher(launcher), (
            f"expected provider launcher for {account_id!r}, got {launcher!r}"
        )
        if len(self.provider_launches) >= self.max_launches:
            raise AssertionError(
                f"provider launch budget exceeded ({len(self.provider_launches) + 1} > "
                f"{self.max_launches}): {self.provider_launches}"
            )
        self.provider_launches.append(account_id)

    def assert_non_provider_launcher(self, account_id, launcher):
        assert not _is_provider_launcher(launcher), (
            f"stop-probe account {account_id!r} must not invoke a provider: {launcher!r}"
        )


# ---------------------------------------------------------------------------
# D-201 mounts & /proc/<pid>/mountinfo helpers (M16-A1)
# ---------------------------------------------------------------------------

def _d201_paths(home_dir=None):
    """Return D-201 enrolled (sandbox_ro, sandbox_rw) path lists for Devin."""
    home = os.path.abspath(home_dir if home_dir is not None else os.path.expanduser("~"))
    return (
        [os.path.join(home, ".local", "bin")],
        [os.path.join(home, rel) for rel in (
            ".config/devin", ".local/share/devin", ".cache/devin", ".devin")],
    )


def _setup_d201_home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    ro, rw = _d201_paths(home)
    for d in (*ro, *rw):
        os.makedirs(d, exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    return home, ro, rw


def _parse_mountinfo(lines):
    out = {}
    for raw in lines:
        left, _, right = raw.strip().partition(" - ")
        lf, rf = left.split(), right.split()
        if len(lf) >= 6 and len(rf) >= 2:
            out[lf[4].replace("\\040", " ")] = (rf[0], "ro" in lf[5].split(","))
    return out


def _find_sandboxed_mountinfo(pids, *, data_dir, home):
    repos_real = os.path.realpath(os.path.join(data_dir, "repos"))
    home_real = os.path.realpath(home)
    for pid in pids:
        try:
            with open(f"/proc/{pid}/mountinfo") as f:
                info = _parse_mountinfo(f)
        except OSError:
            continue
        r, rep, hm = info.get("/"), info.get(repos_real), info.get(home_real)
        if r and r[1] and rep and rep[0] == "tmpfs" and hm and hm[0] == "tmpfs":
            return pid, info
    return None, None


def _assert_d201_mountinfo(info, *, data_dir, home, cwd, inbox, ro_paths, rw_paths):
    assert info["/"][1] is True
    assert info[os.path.realpath(os.path.join(data_dir, "repos"))][0] == "tmpfs"
    assert info[os.path.realpath(home)] == ("tmpfs", True)
    for path in (*rw_paths, cwd, inbox):
        real = os.path.realpath(path)
        assert real in info and info[real][1] is False, f"expected rw mount: {real}"
    for path in ro_paths:
        real = os.path.realpath(path)
        assert real in info and info[real][1] is True, f"expected ro mount: {real}"


# ---------------------------------------------------------------------------
# Log-free liveness & structured non-log rate-limit observation (M16-F3)
# ---------------------------------------------------------------------------

def _open_db_ro(db_path):
    return sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)


def _install_no_secret_read_guard(monkeypatch, forbidden_roots):
    """Fail immediately if coordinator/test Python or subprocesses read logs or auth files."""
    roots = [os.path.realpath(p) for p in forbidden_roots]
    log_roots = [
        r for r in roots
        if os.path.basename(r) == "logs" or r.endswith(".log") or f"{os.sep}logs{os.sep}" in r
    ]
    auth_roots = [r for r in roots if r not in log_roots]
    real_open = builtins.open
    real_io_open = io.open
    real_path_open = Path.open
    real_os_open = os.open
    real_popen = subprocess.Popen

    def _check_path(target, *, write_only_os_open=False):
        if isinstance(target, int):
            return
        try:
            rp = os.path.realpath(os.fsdecode(os.fspath(target)))
        except TypeError:
            return
        for root in roots:
            if rp == root or rp.startswith(root + os.sep):
                if write_only_os_open:
                    raise AssertionError(f"forbidden secret/log read via os.open: {rp}")
                raise AssertionError(f"forbidden secret/log file opened: {rp}")

    def _matches_root(token, target_roots):
        if not target_roots or not isinstance(token, (str, bytes, os.PathLike)):
            return None
        try:
            s = os.fsdecode(os.fspath(token)) if isinstance(token, os.PathLike) else (
                os.fsdecode(token) if isinstance(token, bytes) else token
            )
        except TypeError:
            return None
        try:
            rp = os.path.realpath(s)
        except (OSError, ValueError):
            rp = None
        for root in target_roots:
            if rp is not None and (rp == root or rp.startswith(root + os.sep)):
                return root
            if root in s:
                return root
        return None

    def _is_scopepilot_enroll(tokens):
        if len(tokens) < 4:
            return False
        if not os.path.basename(tokens[0]).startswith("python"):
            return False
        return ("-m" in tokens and "scopepilot" in tokens
                and "account" in tokens and "enroll" in tokens)

    def _check_subprocess(args, kwargs):
        cwd = kwargs.get("cwd")
        if cwd is not None:
            hit = _matches_root(cwd, roots)
            if hit:
                raise AssertionError(f"forbidden secret/log cwd in subprocess: {hit}")
        if isinstance(args, (str, bytes)):
            s = os.fsdecode(args) if isinstance(args, bytes) else args
            hit = _matches_root(s, roots)
            if hit:
                raise AssertionError(f"forbidden secret/log command in subprocess: {hit}")
            return
        tokens = [
            os.fsdecode(os.fspath(a)) if isinstance(a, (bytes, os.PathLike)) else str(a)
            for a in args
        ]
        if not tokens:
            return
        for tok in tokens:
            hit_log = _matches_root(tok, log_roots)
            if hit_log:
                raise AssertionError(f"forbidden log path in subprocess argv: {hit_log}")
        exe = os.path.basename(tokens[0])
        if exe in ("systemd-run", "bwrap"):
            bwrap_indices = [i for i, t in enumerate(tokens) if os.path.basename(t) == "bwrap"]
            if bwrap_indices:
                tail = tokens[bwrap_indices[0] + 1:]
                if "--" in tail:
                    payload = tail[tail.index("--") + 1:]
                    for tok in payload:
                        hit = _matches_root(tok, auth_roots)
                        if hit:
                            raise AssertionError(f"forbidden auth path in sandbox payload argv: {hit}")
            return
        if _is_scopepilot_enroll(tokens):
            for i, tok in enumerate(tokens):
                if _matches_root(tok, auth_roots):
                    if i == 0 or tokens[i - 1] not in ("--sandbox-ro", "--sandbox-rw"):
                        raise AssertionError(f"forbidden auth path in enroll argv: {tok}")
            return
        for tok in tokens:
            hit = _matches_root(tok, auth_roots)
            if hit:
                raise AssertionError(f"forbidden auth path in subprocess argv: {hit}")

    def guarded_open(file, *args, **kwargs):
        _check_path(file)
        return real_open(file, *args, **kwargs)

    def guarded_io_open(file, *args, **kwargs):
        _check_path(file)
        return real_io_open(file, *args, **kwargs)

    def guarded_path_open(self, *args, **kwargs):
        _check_path(self)
        return real_path_open(self, *args, **kwargs)

    def guarded_os_open(path, flags, *args, **kwargs):
        if (flags & os.O_ACCMODE) != os.O_WRONLY:
            _check_path(path, write_only_os_open=True)
        return real_os_open(path, flags, *args, **kwargs)

    class GuardedPopen(real_popen):
        def __init__(self, args, *pargs, **kwargs):
            _check_subprocess(args, kwargs)
            super().__init__(args, *pargs, **kwargs)

    monkeypatch.setattr(builtins, "open", guarded_open)
    monkeypatch.setattr(io, "open", guarded_io_open)
    monkeypatch.setattr(Path, "open", guarded_path_open)
    monkeypatch.setattr(os, "open", guarded_os_open)
    monkeypatch.setattr(subprocess, "Popen", GuardedPopen)
    return real_open


def _outcome_safe(value):
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, (list, tuple)):
        return [_outcome_safe(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _outcome_safe(v) for k, v in value.items()}
    return str(value)


class _LiveOutcomeRecorder:
    """Atomic, secret-safe structured outcome for one live/fake W3 run.

    Provider facts come only from LocalRunner.read_provider_diagnostic(), the
    coordinator-owned structured capture interface. Raw worker logs and auth
    files are never opened; absent or malformed diagnostics remain UNKNOWN.
    """

    def __init__(self, path, *, provider_account_id, provider_name, harness):
        self.path = Path(path) if path is not None else None
        self._runner = None
        self._diag_loaded = False
        self._active_stage = None
        self._scope_observed = False
        self.data = {
            "schema": _LIVE_OUTCOME_SCHEMA,
            "created_at": time.time(),
            "provider": {
                "account_id": provider_account_id,
                "name": provider_name,
                "harness": harness,
            },
            "attempt_id": None,
            "provider_diagnostic_schema": LOCAL_PROVIDER_DIAG_SCHEMA,
            "provider_diagnostic_available": False,
            "provider_diagnostic_state": "unavailable",
            "provider_diagnostic_error": None,
            "provider_diagnostic_path": None,
            "provider_exit_code": None,
            "provider_exit_code_status": "not-exited-or-unavailable",
            "quota_classifier": {
                "classifier": _CAPTURE_CLASSIFIER,
                "outcome": quota.UNKNOWN,
                "rate_limited": False,
                "input_source": "unavailable",
            },
            "auth_classification": "unknown",
            "startup_classification": "unknown",
            "stages": {
                stage: {"reached": False} for stage in _OUTCOME_STAGE_ORDER
            },
            "stage_reached": "none",
            "failure_stage": None,
            "terminal_result": "incomplete",
            "stderr_tail_sanitized": [],
            "capture": {},
            "limitations": [],
            "secrecy": {
                "raw_worker_log_read": False,
                "auth_files_read": False,
                "provider_output_source": "LocalRunner.read_provider_diagnostic",
                "stderr_tail": "at most 20 lines; host-side re-sanitized",
            },
        }

    def _add_limitation(self, text):
        if text not in self.data["limitations"]:
            self.data["limitations"].append(text)

    def begin(self, stage):
        self._active_stage = stage

    def mark(self, stage, **details):
        if stage not in self.data["stages"]:
            return
        entry = self.data["stages"][stage]
        entry["reached"] = True
        for key, value in details.items():
            entry[key] = _outcome_safe(value)
        reached = [s for s in _OUTCOME_STAGE_ORDER if self.data["stages"][s]["reached"]]
        self.data["stage_reached"] = reached[-1] if reached else "none"
        if self._active_stage == stage:
            self._active_stage = None

    def set_attempt(self, attempt_id, runner=None):
        self.data["attempt_id"] = attempt_id
        self._runner = runner

    def set_scope_observed(self, observed, unit=None):
        self._scope_observed = bool(observed)
        launch = self.data["stages"]["launch"]
        launch["scope_observed"] = bool(observed)
        if unit:
            launch["scope_unit"] = unit

    def note_exception(self, exc):
        self.data["error_type"] = type(exc).__name__
        detail = _redact(str(exc)[:500])
        self.data["error_detail_sanitized"] = detail[:1000]
        self.data["failure_stage"] = (
            self._active_stage
            or (self.data["stage_reached"] if self.data["stage_reached"] != "none" else "setup")
        )

    @staticmethod
    def _diag_error(value):
        if value in (None, "missing", "unreadable", "oversized", "malformed"):
            return value
        return "unknown"

    def _load_provider_diag(self):
        if self._diag_loaded:
            return
        self._diag_loaded = True
        attempt_id = self.data["attempt_id"]
        if attempt_id is None:
            return
        reader = (getattr(self._runner, "read_provider_diagnostic", None)
                  if self._runner is not None else None)
        if not callable(reader):
            self._add_limitation(
                "LocalRunner structured provider diagnostic interface is unavailable; "
                "provider output cannot be classified without reading forbidden raw worker logs"
            )
            return
        try:
            diag = reader(attempt_id)
        except Exception as exc:
            self._add_limitation(
                "provider diagnostic read failed with "
                f"{type(exc).__name__}; classification fails closed without raw worker logs"
            )
            return
        if (not isinstance(diag, dict)
                or diag.get("schema") != LOCAL_PROVIDER_DIAG_SCHEMA
                or diag.get("attempt_id") != attempt_id):
            self._add_limitation(
                "provider diagnostic was missing, malformed, or bound to the wrong attempt; "
                "classification fails closed without raw worker logs"
            )
            return

        available = diag.get("available") is True
        error = self._diag_error(diag.get("error"))
        state = diag.get("state")
        if state not in (_LOCAL_DIAG_STATES | {"unavailable"}):
            self._add_limitation(
                "provider diagnostic state was absent or untrusted and was ignored"
            )
            state = "unavailable" if not available else "supervisor-error"

        exit_code = diag.get("provider_exit_code")
        if (not isinstance(exit_code, int) or isinstance(exit_code, bool)
                or not -128 <= exit_code <= 255):
            exit_code = None

        qc = diag.get("quota_classifier") if isinstance(diag.get("quota_classifier"), dict) else {}
        outcome = qc.get("outcome")
        if outcome not in _LOCAL_DIAG_OUTCOMES:
            outcome = quota.UNKNOWN
        input_source = qc.get("input_source")
        if input_source not in (_CAPTURE_CLASSIFIER, "unavailable"):
            input_source = "unavailable"
        if input_source != _CAPTURE_CLASSIFIER and outcome != quota.UNKNOWN:
            outcome = quota.UNKNOWN

        auth = diag.get("auth_classification")
        if auth not in _LOCAL_DIAG_AUTH:
            auth = "unknown"
        startup = diag.get("startup_classification")
        if startup not in _LOCAL_DIAG_STARTUPS:
            startup = "unknown"

        raw_lines = diag.get("stderr_tail_sanitized")
        if not isinstance(raw_lines, list):
            raw_lines = []
        lines = [
            _sanitize_err_line(str(line)[:2000])[:2000]
            for line in raw_lines[-20:]
        ]

        cap = diag.get("capture") if isinstance(diag.get("capture"), dict) else {}
        def nonneg_int(name):
            value = cap.get(name)
            if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                return min(value, 10**15)
            return 0
        capture = {
            "max_tail_lines": 20,
            "max_line_bytes": 2000,
            "stderr_truncated": cap.get("stderr_truncated") is True,
            "stderr_lines_seen": nonneg_int("stderr_lines_seen"),
            "stdout_bytes": nonneg_int("stdout_bytes"),
            "stderr_bytes": nonneg_int("stderr_bytes"),
            "stdout_eof": cap.get("stdout_eof") is True,
            "stderr_eof": cap.get("stderr_eof") is True,
        }

        diag_path = diag.get("diagnostic_path")
        self.data.update({
            "provider_diagnostic_available": available,
            "provider_diagnostic_state": state,
            "provider_diagnostic_error": error,
            "provider_diagnostic_path": diag_path if isinstance(diag_path, str) else None,
            "provider_exit_code": exit_code,
            "provider_exit_code_status": (
                "observed" if exit_code is not None else "not-exited-or-unavailable"),
            "quota_classifier": {
                "classifier": _CAPTURE_CLASSIFIER,
                "outcome": outcome,
                "rate_limited": outcome == quota.QUOTA,
                "input_source": input_source,
            },
            "auth_classification": auth,
            "startup_classification": startup,
            "stderr_tail_sanitized": lines,
            "capture": capture,
        })
        if not available or error is not None:
            self._add_limitation(
                f"structured provider diagnostic unavailable ({error or 'unknown'}); "
                "provider output cannot be classified without reading forbidden raw worker logs"
            )
        self._add_limitation(
            "provider diagnostics are bounded operational evidence, not trusted "
            "termination or quota authority"
        )

    def _finalize_classification(self):
        error_type = self.data.get("error_type")
        if error_type == "Skipped":
            result = "skipped"
        elif error_type:
            result = "failed"
        elif self.data["stages"]["stop"]["reached"]:
            result = "passed"
        else:
            result = "incomplete"
        self.data["terminal_result"] = result

    def write(self):
        if self.path is None:
            return
        self._load_provider_diag()
        self._finalize_classification()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.path.parent),
            prefix=self.path.name + ".", suffix=".tmp",
        )
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(self.data, f, indent=2, sort_keys=True)
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_name, self.path)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise


def _rate_limit_without_logs(runner, attempt_id, *, db_path=None, conn=None):
    """Inspect only structured non-log coordinator state for quota/rate-limit proof."""
    hrow = {}
    if runner is not None and attempt_id and hasattr(runner, "handle_for"):
        handle = runner.handle_for(attempt_id)
        if handle and hasattr(runner, "_load"):
            try:
                hrow = runner._load().get("handles", {}).get(handle, {})
            except Exception:
                hrow = {}
    exit_code = hrow.get("exit_code")
    if hrow.get("error_class") == "quota" or hrow.get("rate_limited") is True:
        return True, "runner-handle", str(hrow.get("error_class") or "rate_limited"), exit_code

    own = None
    if conn is None and db_path and os.path.exists(db_path):
        own = _open_db_ro(db_path)
        own.row_factory = sqlite3.Row
        conn = own
    try:
        if conn is not None and attempt_id:
            att = conn.execute(
                "SELECT account_id FROM attempts WHERE attempt_id=?", (attempt_id,)
            ).fetchone()
            if att and att["account_id"]:
                acc = conn.execute(
                    "SELECT health, cooldown_until FROM accounts WHERE account_id=?",
                    (att["account_id"],),
                ).fetchone()
                if acc and acc["health"] == "cooldown":
                    return True, "account-health", f"cooldown_until={acc['cooldown_until']}", exit_code
            for row in conn.execute(
                "SELECT kind, payload FROM events WHERE attempt_id=? ORDER BY event_id DESC",
                (attempt_id,),
            ):
                try:
                    payload = json.loads(row["payload"] or "{}")
                except (TypeError, ValueError):
                    continue
                if not isinstance(payload, dict):
                    continue
                if payload.get("error_class") == "quota":
                    return True, f"event:{row['kind']}", "error_class=quota", exit_code
                for key in ("reason", "error", "detail"):
                    val = payload.get(key)
                    if isinstance(val, str) and RATE_LIMIT.search(val):
                        return True, f"event:{row['kind']}.{key}", val[:120], exit_code
    finally:
        if own is not None:
            own.close()
    return False, None, None, exit_code


def assert_worker_running_no_log(runner, attempt, *, db_path=None, conn=None,
                                 context="without a candidate ref"):
    """Fail fast if worker exited before stop without ever reading worker logs."""
    handle = runner.handle_for(attempt)
    if not handle:
        return
    status = runner.inspect(handle).get("status")
    if status in {"exited", "gone", "unknown"}:
        detected, src, detail, exit_code = _rate_limit_without_logs(
            runner, attempt, db_path=db_path, conn=conn)
        if detected:
            pytest.skip(f"provider rate-limited ({src}: {detail})")
        pytest.fail(
            f"worker exited {context} (attempt={attempt}, status={status}, "
            f"exit_code={exit_code}; worker log not read for secrecy; "
            f"rate-limit status uncertain without logs)"
        )


def assert_worker_running(runner, attempt, log=None):
    """Preserve synthetic unit fixture when log is passed; when None, never read logs."""
    if log is None:
        return assert_worker_running_no_log(runner, attempt)
    handle = runner.handle_for(attempt)
    if handle and runner.inspect(handle)["status"] in {"exited", "gone"}:
        lines = log.read_text(errors="replace").splitlines()[-20:] if log.exists() else []
        pytest.fail("worker exited without a candidate ref; last 20 log lines:\n" + "\n".join(lines))


# ---------------------------------------------------------------------------
# External /proc, cgroup v2, systemd scope, and slot-ordering observations
# ---------------------------------------------------------------------------

def _proc_stat(pid):
    try:
        with open("/proc/sys/kernel/random/boot_id") as f:
            boot = f.read().strip()
        with open(f"/proc/{pid}/stat") as f:
            raw = f.read()
        parts = raw[raw.rfind(")") + 2:].split()
        return {"pid": int(pid), "state": parts[0], "ppid": int(parts[1]),
                "identity": (boot, parts[19])}
    except (OSError, IndexError, ValueError):
        return None


def _pid_identity_state(pid, expected_identity=None):
    info = _proc_stat(pid)
    if info is None:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return "gone"
        except OSError:
            return "unverifiable"
        return "unverifiable"
    if info["state"] == "Z":
        return "gone"
    if expected_identity is None:
        return "ours"
    return "ours" if info["identity"] == tuple(expected_identity) else "gone"


def _proc_cgroup(pid):
    try:
        with open(f"/proc/{pid}/cgroup") as f:
            for line in f:
                if line.startswith("0::"):
                    return line.split("::", 1)[1].strip() or None
    except OSError:
        return None
    return None


def _descendant_pids(root_pid):
    children = {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        info = _proc_stat(int(name))
        if info and info["state"] != "Z":
            children.setdefault(info["ppid"], []).append(info["pid"])
    out, seen, stack = [], {root_pid}, list(children.get(root_pid, ()))
    while stack:
        pid = stack.pop(0)
        if pid not in seen:
            seen.add(pid)
            out.append(pid)
            stack.extend(children.get(pid, ()))
    return out


def _systemctl_show(unit):
    if not unit or not _SYSTEMCTL:
        return {"available": False}
    proc = subprocess.run(
        [_SYSTEMCTL, "--user", "show", unit,
         "--property=ControlGroup,ActiveState,SubState,LoadState"],
        capture_output=True, text=True, timeout=5,
    )
    if proc.returncode != 0:
        return {"available": False}
    props = {"available": True}
    for line in proc.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            props[k.strip()] = v.strip()
    return props


def _norm_unit(val):
    if not isinstance(val, str) or not val.strip():
        return None
    s = val.strip()
    return s if s.endswith(".scope") else f"{s}.scope"


def _norm_cg(val):
    if not isinstance(val, str) or not val.strip():
        return None, None
    s = val.strip()
    if s.startswith("/sys/fs/cgroup/"):
        return s[len("/sys/fs/cgroup"):], s
    return (s, "/sys/fs/cgroup" + s) if s.startswith("/") else (None, None)


def _load_json_if_exists(path):
    if path and os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    return None


def _resolve_scope(runner, attempt_id, *, handle=None):
    """Coordinate D-228 scope unit & cgroup path across runner, intent, and kernel."""
    if handle is None and runner is not None and hasattr(runner, "handle_for"):
        handle = runner.handle_for(attempt_id)
    sources = []
    for getter in (
        lambda: runner.inspect(handle) if handle and hasattr(runner, "inspect") else None,
        lambda: runner._load().get("handles", {}).get(handle) if handle and hasattr(runner, "_load") else None,
        lambda: _load_json_if_exists(runner._intents._path(attempt_id))
        if hasattr(runner, "_intents") else None,
    ):
        try:
            obj = getter()
            if isinstance(obj, dict):
                sources.append(obj)
        except Exception:
            pass

    unit = cg_rel = cg_fs = pid = None
    for obj in sources:
        pid = pid or obj.get("pid")
        for k in _UNIT_KEYS:
            if unit is None and obj.get(k):
                unit = _norm_unit(obj[k])
        if unit is None:
            for v in obj.values():
                if isinstance(v, str) and _SCOPE_UNIT_RE.match(v.strip()):
                    unit = _norm_unit(v)
                    break
        for k in _CG_KEYS:
            if cg_rel is None and obj.get(k):
                cg_rel, cg_fs = _norm_cg(obj[k])

    self_cg = _proc_cgroup(os.getpid())
    if isinstance(pid, int) and pid > 0 and (cg_rel is None or unit is None):
        for cand_pid in (pid, *_descendant_pids(pid)):
            pcg = _proc_cgroup(cand_pid)
            if pcg and pcg != self_cg and pcg.endswith(".scope"):
                cg_rel, cg_fs = cg_rel or pcg, cg_fs or ("/sys/fs/cgroup" + pcg)
                unit = unit or os.path.basename(pcg)
                break

    if unit is None:
        cand = f"sp-att-{attempt_id}.scope"
        show = _systemctl_show(cand)
        if show.get("available") and (
                show.get("LoadState") == "loaded"
                or show.get("ActiveState") in ("active", "deactivating")
                or show.get("ControlGroup")):
            unit = cand
            if cg_rel is None and show.get("ControlGroup"):
                cg_rel, cg_fs = _norm_cg(show["ControlGroup"])
    elif cg_rel is None:
        show = _systemctl_show(unit)
        if show.get("ControlGroup"):
            cg_rel, cg_fs = _norm_cg(show["ControlGroup"])

    scoped = bool(unit and cg_rel and cg_rel.endswith(".scope") and cg_rel != self_cg)
    return {"attempt_id": attempt_id, "handle": handle, "pid": pid,
            "unit": unit, "cgroup_rel": cg_rel, "cgroup_fs": cg_fs, "scoped": scoped}


def _read_cgroup_procs(cgroup_fs):
    if not cgroup_fs or not os.path.isdir(cgroup_fs):
        return None
    try:
        with open(os.path.join(cgroup_fs, "cgroup.procs")) as f:
            return sorted(int(tok) for tok in f.read().split() if tok.isdigit())
    except OSError:
        return None


def _observe_scope(unit, cgroup_fs, tracked_pids=(), *, query_systemd=True):
    """External kernel/systemd observation of a cgroup v2 scope & tracked PIDs."""
    ts_ns = time.monotonic_ns()
    procs_raw = _read_cgroup_procs(cgroup_fs)
    cg_pids = procs_raw if procs_raw is not None else []

    if not query_systemd and procs_raw:
        unit_active, unit_gone = True, False
    else:
        show = _systemctl_show(unit) if unit else {"available": False}
        if not cgroup_fs and show.get("ControlGroup"):
            _, cgroup_fs = _norm_cg(show["ControlGroup"])
            procs_raw = _read_cgroup_procs(cgroup_fs)
            cg_pids = procs_raw if procs_raw is not None else []
        avail = bool(show.get("available"))
        ls, ac = show.get("LoadState", ""), show.get("ActiveState", "")
        unit_active = avail and ls == "loaded" and ac in ("active", "deactivating")
        unit_gone = avail and (ls == "not-found" or ac in ("inactive", "failed", ""))

    cg_exists = procs_raw is not None
    cg_empty = (cg_exists and not cg_pids) or (not cg_exists and not unit_active)
    tracked = dict(tracked_pids) if isinstance(tracked_pids, dict) else {p: None for p in tracked_pids}
    for pid in cg_pids:
        if pid not in tracked:
            st = _proc_stat(pid)
            tracked[pid] = st["identity"] if st else None
    states = {pid: _pid_identity_state(pid, ident) for pid, ident in tracked.items()}
    all_dead = bool(states) and all(s == "gone" for s in states.values())
    empty_or_gone = bool(unit or cgroup_fs) and not cg_pids and (cg_empty or unit_gone)
    return {
        "ts_ns": ts_ns, "unit_active": unit_active, "unit_gone": unit_gone,
        "cgroup_pids": cg_pids, "cgroup_empty_or_gone": empty_or_gone,
        "tracked_states": states, "all_tracked_dead": all_dead,
        "process_or_scope_live": bool(cg_pids or any(s != "gone" for s in states.values())),
    }


def _read_slots_ro(db_path, attempt_id):
    conn = _open_db_ro(db_path)
    conn.row_factory = sqlite3.Row
    try:
        att = conn.execute("SELECT state FROM attempts WHERE attempt_id=?", (attempt_id,)).fetchone()
        acc = conn.execute("SELECT COUNT(*) FROM account_slots WHERE attempt_id=?", (attempt_id,)).fetchone()[0]
        wrk = conn.execute("SELECT COUNT(*) FROM worker_slots WHERE attempt_id=?", (attempt_id,)).fetchone()[0]
        free = conn.execute("SELECT COUNT(*) FROM worker_slots WHERE attempt_id IS NULL").fetchone()[0]
        return {"attempt_state": att["state"] if att else None,
                "acct_held": acc, "worker_held": wrk,
                "all_slots_held": (acc == 1 and wrk == 1),
                "worker_slots_free": free, "slots_released": (acc == 0 and wrk == 0)}
    finally:
        conn.close()


def _assert_stop_ordering(pre_obs, pre_slots, samples, post_obs, post_slots, *,
                          require_cgroup_scope, expected_attempt_state="stopped"):
    assert pre_obs["process_or_scope_live"], f"worker not alive before stop: {pre_obs}"
    assert pre_slots["slots_released"] is False, "slots already released before stop"
    if require_cgroup_scope:
        assert pre_obs["unit_active"] and pre_obs["cgroup_pids"], f"scope not active before stop: {pre_obs}"

    t_dead = t_rel = None
    for s in samples:
        live = s["process_or_scope_live"] or (require_cgroup_scope and not s["cgroup_empty_or_gone"])
        if live:
            assert s["slots_released"] is False, f"slots released while scope/processes live: {s}"
        elif t_dead is None:
            t_dead = s["ts_ns"]
        if s["slots_released"] and t_rel is None:
            t_rel = s["ts_ns"]
    if t_dead is not None and t_rel is not None:
        assert t_dead <= t_rel, f"slot release {t_rel} preceded death {t_dead}"

    assert post_obs["all_tracked_dead"], f"tracked processes survived stop: {post_obs['tracked_states']}"
    assert post_obs["cgroup_pids"] == [], f"cgroup.procs not empty: {post_obs['cgroup_pids']}"
    if require_cgroup_scope:
        assert post_obs["cgroup_empty_or_gone"], f"scope not empty/gone after stop: {post_obs}"
    assert post_slots["slots_released"] is True and post_slots["attempt_state"] == expected_attempt_state, post_slots


def _run_stop_with_external_observer(stop_fn, *, db_path, attempt_id, unit, cgroup_fs,
                                     tracked_pids, require_cgroup_scope,
                                     expected_attempt_state="stopped", poll=0.01):
    pre_obs = _observe_scope(unit, cgroup_fs, tracked_pids, query_systemd=True)
    pre_slots = _read_slots_ro(db_path, attempt_id)
    samples, done = [], threading.Event()

    def observer():
        while not done.is_set():
            obs = _observe_scope(unit, cgroup_fs, tracked_pids, query_systemd=False)
            try:
                slots = _read_slots_ro(db_path, attempt_id)
            except sqlite3.Error:
                slots = {"slots_released": False, "attempt_state": None}
            samples.append({**obs, **slots})
            done.wait(poll)

    th = threading.Thread(target=observer, daemon=True)
    th.start()
    try:
        stop_fn()
    finally:
        done.set()
        th.join(timeout=5)
    post_obs = _observe_scope(unit, cgroup_fs, tracked_pids, query_systemd=True)
    post_slots = _read_slots_ro(db_path, attempt_id)
    _assert_stop_ordering(pre_obs, pre_slots, samples, post_obs, post_slots,
                          require_cgroup_scope=require_cgroup_scope,
                          expected_attempt_state=expected_attempt_state)
    return post_obs, post_slots


def _cleanup_scope_and_pids(cgroup_fs, tracked_pids):
    if cgroup_fs and os.path.isdir(cgroup_fs):
        try:
            with open(os.path.join(cgroup_fs, "cgroup.kill"), "w") as f:
                f.write("1\n")
        except OSError:
            pass
    for pid, ident in tracked_pids.items():
        if isinstance(pid, int) and pid > 1 and pid != os.getpid() and ident:
            if _pid_identity_state(pid, ident) == "ours":
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass


def _wait_for_path(path, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            return True
        time.sleep(0.03)
    return False


def _wait_int_file(path, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            try:
                with open(path) as f:
                    raw = f.read().strip()
                if raw:
                    val = int(raw)
                    if val > 0:
                        return val
            except (OSError, ValueError):
                pass
        time.sleep(0.03)
    pytest.fail(f"integer marker {path} did not appear within {timeout}s")


def _proc_nspids(pid):
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("NSpid:"):
                    return tuple(int(tok) for tok in line.split()[1:] if tok.isdigit())
    except OSError:
        pass
    return ()


def _collect_scope_host_pids(runner, attempt_id, *, handle=None, scope_meta=None):
    """Collect live host PIDs belonging to an attempt from kernel cgroup and supervisor tree."""
    if handle is None:
        handle = runner.handle_for(attempt_id)
    if scope_meta is None:
        scope_meta = _resolve_scope(runner, attempt_id, handle=handle)
    pids = []
    if scope_meta.get("cgroup_fs"):
        pids.extend(_read_cgroup_procs(scope_meta["cgroup_fs"]) or ())
    sup_pid = scope_meta.get("pid")
    if sup_pid is None and handle:
        sup_pid = runner.inspect(handle).get("pid")
    if isinstance(sup_pid, int) and sup_pid > 0:
        pids.append(sup_pid)
        pids.extend(_descendant_pids(sup_pid))
    tracked = {}
    for pid in pids:
        if pid not in tracked and (st := _proc_stat(pid)) and st["state"] != "Z":
            tracked[pid] = st["identity"]
    return scope_meta, tracked


def _verify_ns_pids_in_host_pool(runner, attempt_id, expected_ns_pids, *,
                                 handle=None, scope_meta=None, timeout=3.0):
    """Verify worker-written PIDs (host or --unshare-pid namespace) map into host scope PIDs."""
    expected = [p for p in expected_ns_pids if isinstance(p, int) and p > 0]
    deadline = time.monotonic() + timeout
    while True:
        scope_meta, tracked = _collect_scope_host_pids(
            runner, attempt_id, handle=handle, scope_meta=scope_meta)
        ns_map = {}
        for hpid in tracked:
            nsp = _proc_nspids(hpid)
            ns_map[nsp[-1] if nsp else hpid] = hpid
        if tracked and all(ep in ns_map for ep in expected):
            return scope_meta, tracked, {ep: ns_map[ep] for ep in expected}
        if time.monotonic() >= deadline:
            pytest.fail(
                f"expected sandboxed PIDs {expected} not mapped in host pool "
                f"{sorted(tracked)} (ns_map={ns_map})"
            )
        time.sleep(0.03)


def _wait_live_worker_in_scope(runner, attempt_id, *, db_path, data_dir, home, timeout=30):
    """Wait until the sandboxed worker is running inside its D-228 transient scope."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        assert_worker_running_no_log(runner, attempt_id, db_path=db_path,
                                     context="before attempt stop could run")
        meta = _resolve_scope(runner, attempt_id)
        if meta["scoped"]:
            obs = _observe_scope(meta["unit"], meta["cgroup_fs"])
            mount_pid, minfo = _find_sandboxed_mountinfo(
                obs["cgroup_pids"], data_dir=data_dir, home=home)
            if obs["unit_active"] and obs["cgroup_pids"] and mount_pid is not None:
                time.sleep(0.2)
                assert_worker_running_no_log(runner, attempt_id, db_path=db_path,
                                             context="before attempt stop could run")
                obs2 = _observe_scope(meta["unit"], meta["cgroup_fs"])
                if obs2["unit_active"] and obs2["cgroup_pids"]:
                    _, tracked = _collect_scope_host_pids(runner, attempt_id, scope_meta=meta)
                    if tracked:
                        return meta, minfo, tracked
        time.sleep(0.05)
    pytest.fail(f"worker {attempt_id} did not enter active sandboxed scope within {timeout}s "
                "(worker log not read for secrecy)")


def _fetch_candidate_from_inbox(canon, inbox, ref):
    """Fetch attempt candidate ref into canonical using -c core.hooksPath=/dev/null (T1)."""
    result = subprocess.run(
        ["git", "-C", str(canon), "-c", "core.hooksPath=/dev/null",
         "fetch", "--no-tags", str(inbox), f"+{ref}:{ref}"],
        text=True, capture_output=True,
    )
    if result.returncode != 0:
        return None
    rev = subprocess.run(
        ["git", "-C", str(canon), "-c", "core.hooksPath=/dev/null",
         "rev-parse", "--verify", ref],
        text=True, capture_output=True,
    )
    if rev.returncode != 0:
        return None
    return rev.stdout.strip()


def _wait_for_live_scope_or_candidate(runner, attempt_id, *, db_path, data_dir, home,
                                      canon, inbox, ref, timeout=45.0, poll=0.05):
    """Observe the live worker inside its D-228 scope + D-201 mounts without log access."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        meta = _resolve_scope(runner, attempt_id)
        if meta["scoped"]:
            obs = _observe_scope(meta["unit"], meta["cgroup_fs"])
            mount_pid, minfo = _find_sandboxed_mountinfo(
                obs["cgroup_pids"], data_dir=data_dir, home=home)
            if obs["unit_active"] and obs["cgroup_pids"] and mount_pid is not None:
                _, tracked = _collect_scope_host_pids(runner, attempt_id, scope_meta=meta)
                if tracked:
                    return meta, minfo, tracked, None
        fast_sha = _fetch_candidate_from_inbox(canon, inbox, ref)
        if fast_sha:
            handle = runner.handle_for(attempt_id)
            status = runner.inspect(handle).get("status") if handle else "gone"
            if status in {"exited", "gone", "unknown"}:
                return meta, None, {}, fast_sha
        else:
            assert_worker_running_no_log(runner, attempt_id, db_path=db_path,
                                         context="before entering sandboxed scope")
        time.sleep(poll)
    fast_sha = _fetch_candidate_from_inbox(canon, inbox, ref)
    if fast_sha:
        handle = runner.handle_for(attempt_id)
        status = runner.inspect(handle).get("status") if handle else "gone"
        if status in {"exited", "gone", "unknown"}:
            return _resolve_scope(runner, attempt_id), None, {}, fast_sha
    pytest.fail(f"worker {attempt_id} did not enter active sandboxed scope within {timeout}s "
                "(worker log not read for secrecy)")


def _wait_for_candidate_no_log(cli, runner, attempt_id, *, canon, inbox, db_path,
                               project="canary", timeout=1200.0, poll=5.0):
    """Poll run status + inbox candidate ref without ever opening worker logs."""
    ref = gitops.attempt_ref(attempt_id)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = cli("run", "status", "--project", project)
        assert any(a["attempt_id"] == attempt_id for a in status["attempts"])
        sha = _fetch_candidate_from_inbox(canon, inbox, ref)
        if sha:
            return sha
        handle = runner.handle_for(attempt_id)
        if handle and runner.inspect(handle).get("status") in {"exited", "gone", "unknown"}:
            # Avoid push-then-exit race: re-check inbox once before failing.
            sha = _fetch_candidate_from_inbox(canon, inbox, ref)
            if sha:
                return sha
            assert_worker_running_no_log(runner, attempt_id, db_path=db_path,
                                         context="without a candidate ref")
        time.sleep(poll)
    sha = _fetch_candidate_from_inbox(canon, inbox, ref)
    assert sha, (
        f"candidate ref absent after {timeout}s for attempt={attempt_id} "
        "(worker log not read for secrecy)"
    )
    return sha


def _wait_scope_drained(unit, cgroup_fs, tracked_pids, *, timeout=5.0):
    deadline = time.monotonic() + timeout
    while True:
        obs = _observe_scope(unit, cgroup_fs, tracked_pids, query_systemd=True)
        tracked_dead = (not tracked_pids) or obs["all_tracked_dead"]
        if obs["cgroup_empty_or_gone"] and tracked_dead:
            return obs
        if time.monotonic() >= deadline:
            return obs
        time.sleep(0.05)


def _run_d233_w3_flow(*, data, provider_account_id, provider_name, harness,
                      outcome_path=None, selector_model=None, **kwargs):
    """Run the W3 flow and always write one bounded structured outcome file."""
    if outcome_path is None:
        outcome_path = Path(data) / _LIVE_OUTCOME_NAME
    recorder = _LiveOutcomeRecorder(
        outcome_path, provider_account_id=provider_account_id,
        provider_name=provider_name, harness=harness,
    )
    try:
        summary = _run_d233_w3_flow_impl(
            data=data, provider_account_id=provider_account_id,
            provider_name=provider_name, harness=harness,
            outcome=recorder, selector_model=selector_model, **kwargs,
        )
        if isinstance(summary, dict):
            summary["outcome_file"] = str(outcome_path)
        return summary
    except BaseException as exc:
        recorder.note_exception(exc)
        raise
    finally:
        recorder.write()


def _run_d233_w3_flow_impl(*, data, seed, cli, d201_ro, d201_rw, home,
                           provider_account_id, provider_name, harness,
                           provider_launcher, is_provider_run=True,
                           candidate_timeout=1200.0, candidate_poll=5.0,
                           scope_timeout=45.0,
                           on_candidate_scope_observed=None,
                           on_pre_stop=None, monkeypatch=None, outcome=None,
                           selector_model=None):
    """Shared D-233 + M22-SUBMISSION-SCOPE single-provider W3 canary driver.

    Executes at most ONE provider ``run start`` with ``_W3_TASK_GOAL``
    (instructing the provider to push the candidate then remain alive until
    stopped): observes D-201 mounts and ``sp-att-<attempt>.scope`` while live,
    waits log-free for the candidate ref, fetches via
    ``-c core.hooksPath=/dev/null``, submits via ``attempt submit`` (slots stay
    held while scope is live), runs SHA-bound ``submission verify`` and PASS
    ``gate verdict``, and calls ``attempt stop`` on that SAME live submitted/
    approved attempt, proving scope empty/gone and all tracked PIDs dead BEFORE
    slot release while preserving receipt, SHA, verdict, fence, and task
    status. Treats early provider exit as an explicit failure/limitation and
    never fakes it with a second attempt.
    """
    budget = _ProviderLaunchBudget(max_launches=1)

    def outcome_begin(stage):
        if outcome is not None:
            outcome.begin(stage)

    def outcome_mark(stage, **details):
        if outcome is not None:
            outcome.mark(stage, **details)

    outcome_begin("setup")

    cli("project", "create", "--id", "canary", "--owner", "operator",
        "--goal-rev", "G1", "--outcome", _W3_TASK_GOAL)
    ledger = write_empty_teamrun_ledger(
        Path(data) / "shadow-cutover-ledger.json")
    cutover_project_live(cli, "canary", ledger)
    canon = data / "repos" / "canary.git"
    subprocess.run(["git", "clone", str(canon), str(seed)], check=True, capture_output=True)
    subprocess.run(["git", "-c", "user.name=Canary", "-c", "user.email=canary@example.invalid",
                    "commit", "--allow-empty", "-m", "base"], cwd=seed, check=True, capture_output=True)
    base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=seed, text=True).strip()
    subprocess.run(["git", "fetch", str(seed), "HEAD:refs/heads/staging"], cwd=canon,
                   check=True, capture_output=True)

    enroll_cmd = [
        "account", "enroll", "--id", provider_account_id, "--alias", provider_account_id,
        "--provider", provider_name, "--harness", harness, "--owner", "operator",
        "--grant", "canary:worker:local", "--launcher", provider_launcher,
    ]
    for p in d201_ro:
        enroll_cmd.extend(["--sandbox-ro", p])
    for p in d201_rw:
        enroll_cmd.extend(["--sandbox-rw", p])
    cli(*enroll_cmd)
    cli("account", "verify", "--id", provider_account_id, "--assurance", "operator-attested")
    cli("check", "define", "--id", "pytest-canary", "--project", "canary",
        "--argv", json.dumps(CANARY_CHECK))
    selector = {"mode": "exact", "id": provider_account_id}
    if selector_model is not None:
        selector["model"] = selector_model
    cli("task", "add", "--id", "canary-task", "--project", "canary",
        "--goal-rev", "G1", "--milestone-rev", "M1", "--outcome-id", "O1",
        "--role", "worker", "--backend", "local", "--selector",
        json.dumps(selector), "--base-sha", base,
        "--allowed-paths", json.dumps(["canary.py", "tests/test_canary.py"]),
        "--checks", '["pytest-canary@1"]', "--criteria", '["AC-add"]')
    cli("plan", "approve", "--project", "canary", "--milestone-rev", "M1")

    db_path = str(next(data.glob("*.db")))
    with contextlib.closing(_open_db_ro(db_path)) as db:
        acc = db.execute(
            "SELECT sandbox_ro_paths, sandbox_rw_paths FROM accounts WHERE account_id=?",
            (provider_account_id,),
        ).fetchone()
    assert json.loads(acc[0]) == list(d201_ro) and json.loads(acc[1]) == list(d201_rw)

    runner = LocalRunner(str(data / "local-runner.json"))
    attempt = None
    scope_meta, tracked = {}, {}
    try:
        if is_provider_run:
            budget.claim_provider_launch(provider_account_id, provider_launcher)
        outcome_begin("launch")
        launch = cli("run", "start", "--project", "canary", "--worker-slots", "1")
        assert len(launch["launched"]) == 1, launch
        attempt = launch["launched"][0]
        outcome_mark("launch", attempt=attempt)
        with contextlib.closing(_open_db_ro(db_path)) as db:
            arow = db.execute(
                "SELECT account_id FROM attempts WHERE attempt_id=?", (attempt,)
            ).fetchone()
        assert arow is not None and arow[0] == provider_account_id

        inbox = data / "inbox" / f"{attempt}.git"
        if outcome is not None:
            outcome.set_attempt(attempt, runner)
        ref = gitops.attempt_ref(attempt)
        outcome_begin("candidate")
        scope_meta, minfo, tracked, fast_sha = _wait_for_live_scope_or_candidate(
            runner, attempt, db_path=db_path, data_dir=str(data), home=home,
            canon=canon, inbox=inbox, ref=ref, timeout=scope_timeout,
        )
        if outcome is not None:
            outcome.set_scope_observed(minfo is not None, scope_meta.get("unit"))
        if minfo is not None:
            assert scope_meta["scoped"] is True
            assert scope_meta["unit"] == f"sp-att-{attempt}.scope"
            _assert_d201_mountinfo(
                minfo, data_dir=str(data), home=home,
                cwd=str(data / "workdirs" / attempt),
                inbox=str(inbox),
                ro_paths=d201_ro, rw_paths=d201_rw,
            )
        if on_candidate_scope_observed is not None:
            assert minfo is not None, "D-201 mountinfo was not observed before releasing push"
            on_candidate_scope_observed(attempt, str(data / "workdirs" / attempt))

        sha = fast_sha or _wait_for_candidate_no_log(
            cli, runner, attempt, canon=canon, inbox=inbox, db_path=db_path,
            project="canary", timeout=candidate_timeout, poll=candidate_poll,
        )
        outcome_mark("candidate", sha=sha)
        outcome_begin("submission")
        sub = cli("attempt", "submit", "--id", attempt, "--candidate", sha,
                  "--idempotency-key", "canary-submission")
        assert sub["submission_id"] == f"sub-{attempt}"
        outcome_mark("submission", submission_id=sub["submission_id"])
        post_submit_slots = _read_slots_ro(db_path, attempt)
        assert post_submit_slots["attempt_state"] == "submitted"
        released_at_submit = post_submit_slots["slots_released"]

        outcome_begin("check")
        verification = cli("submission", "verify", "--attempt", attempt, "--project", "canary")
        assert verification["problems"] == [], verification
        assert len(verification["check_results"]) == 1
        result_id = verification["check_results"][0]
        with contextlib.closing(_open_db_ro(db_path)) as db:
            row = db.execute(
                "SELECT sha, exit_status FROM check_results WHERE result_id=?",
                (result_id,),
            ).fetchone()
        assert row is not None and tuple(row) == (sha, 0)
        outcome_mark("check", result_id=result_id, sha=sha, exit_status=0)
        outcome_begin("verdict")
        verdict = cli(
            "gate", "verdict", "--review-job", "canary-review",
            "--gate", "task", "--project", "canary", "--subject", "canary-task-r1",
            "--criteria-rev", "1", "--verdict", "PASS", "--candidate-sha", sha,
            "--evidence", json.dumps({"AC-add": verification["check_results"]}),
        )
        assert verdict["verdict_id"]
        outcome_mark("verdict", verdict_id=verdict["verdict_id"], verdict="PASS")

        with contextlib.closing(_open_db_ro(db_path)) as db:
            snap_before = {
                "sub": tuple(db.execute(
                    "SELECT submission_id, candidate_sha, fence FROM submissions"
                    " WHERE attempt_id=?", (attempt,),
                ).fetchone()),
                "task": tuple(db.execute(
                    "SELECT status, active_fence FROM tasks"
                    " WHERE task_id='canary-task' AND task_revision=1"
                ).fetchone()),
                "verdict": tuple(db.execute(
                    "SELECT verdict_id, verdict, candidate_sha FROM verdicts"
                    " WHERE verdict_id=?", (verdict["verdict_id"],),
                ).fetchone()),
                "total_attempts": db.execute(
                    "SELECT COUNT(*) FROM attempts WHERE project_id='canary'"
                ).fetchone()[0],
            }
        assert snap_before["task"][0] == "approved"
        assert snap_before["verdict"] == (verdict["verdict_id"], "PASS", sha)
        assert snap_before["total_attempts"] == 1

        if on_pre_stop is not None and not released_at_submit:
            on_pre_stop(attempt, str(data / "workdirs" / attempt), runner, scope_meta)

        outcome_begin("stop")
        if scope_meta.get("scoped"):
            scope_meta, latest_tracked = _collect_scope_host_pids(
                runner, attempt, scope_meta=scope_meta,
            )
            for pid, ident in latest_tracked.items():
                tracked.setdefault(pid, ident)

        handle = runner.handle_for(attempt)
        handle_status = runner.inspect(handle).get("status") if handle else "gone"
        pre_slots = _read_slots_ro(db_path, attempt)
        pre_obs = (
            _observe_scope(scope_meta.get("unit"), scope_meta.get("cgroup_fs"),
                           tracked, query_systemd=True)
            if (scope_meta.get("unit") or scope_meta.get("cgroup_fs"))
            else {"process_or_scope_live": False, "unit_active": False, "cgroup_pids": []}
        )
        if (released_at_submit
                or pre_slots["slots_released"]
                or not pre_slots["all_slots_held"]
                or handle_status != "running"
                or not scope_meta.get("scoped")
                or minfo is None
                or not pre_obs["process_or_scope_live"]
                or not pre_obs["unit_active"]
                or not pre_obs["cgroup_pids"]):
            pytest.fail(
                f"early provider exit / missing live scope after pushing candidate {sha} "
                f"(attempt={attempt}, unit={scope_meta.get('unit')}, "
                f"mountinfo_observed={minfo is not None}, "
                f"released_at_submit={released_at_submit}, "
                f"slots_released={pre_slots['slots_released']}, "
                f"runner_status={handle_status}, unit_active={pre_obs['unit_active']}, "
                f"cgroup_pids={pre_obs['cgroup_pids']}): "
                "W3 requires the same live provider scope to remain alive after "
                "pushing candidate -> submit -> verify -> verdict until `attempt stop` "
                "kills it and proves empty/gone before slot release; early exit is an "
                "explicit limitation/fail and is never faked with a second attempt "
                "(worker log not read for secrecy)."
            )

        assert_worker_running_no_log(
            runner, attempt, db_path=db_path,
            context="immediately before attempt stop on submitted/approved attempt",
        )
        boundary_obs = []
        if monkeypatch is not None:
            orig_release = scheduler.release_slots

            def guarded_release(conn, aid):
                if aid == attempt:
                    obs = _observe_scope(scope_meta["unit"], scope_meta["cgroup_fs"], tracked)
                    boundary_obs.append(obs)
                    assert obs["all_tracked_dead"], f"process survived until release_slots: {obs}"
                    assert obs["cgroup_pids"] == [], f"cgroup.procs non-empty at release_slots: {obs}"
                    assert obs["cgroup_empty_or_gone"]
                return orig_release(conn, aid)

            monkeypatch.setattr(scheduler, "release_slots", guarded_release)

        post_obs, post_slots = _run_stop_with_external_observer(
            lambda: cli("attempt", "stop", "--id", attempt),
            db_path=db_path, attempt_id=attempt,
            unit=scope_meta["unit"], cgroup_fs=scope_meta["cgroup_fs"],
            tracked_pids=tracked, require_cgroup_scope=True,
            expected_attempt_state="submitted",
        )
        if monkeypatch is not None:
            assert len(boundary_obs) == 1
        assert runner.inspect(runner.handle_for(attempt))["status"] in _TERMINAL_STATUSES
        assert post_obs["cgroup_empty_or_gone"] and post_obs["all_tracked_dead"]
        assert post_obs["cgroup_pids"] == []
        assert post_slots["slots_released"] is True
        assert post_slots["acct_held"] == 0 and post_slots["worker_held"] == 0
        assert post_slots["attempt_state"] == "submitted"
        assert post_slots["worker_slots_free"] == 1
        outcome_mark("stop", state=post_slots["attempt_state"], slots_released=True)

        with contextlib.closing(_open_db_ro(db_path)) as db:
            snap_after = {
                "sub": tuple(db.execute(
                    "SELECT submission_id, candidate_sha, fence FROM submissions"
                    " WHERE attempt_id=?", (attempt,),
                ).fetchone()),
                "task": tuple(db.execute(
                    "SELECT status, active_fence FROM tasks"
                    " WHERE task_id='canary-task' AND task_revision=1"
                ).fetchone()),
                "verdict": tuple(db.execute(
                    "SELECT verdict_id, verdict, candidate_sha FROM verdicts"
                    " WHERE verdict_id=?", (verdict["verdict_id"],),
                ).fetchone()),
                "total_attempts": db.execute(
                    "SELECT COUNT(*) FROM attempts WHERE project_id='canary'"
                ).fetchone()[0],
            }
        assert snap_after == snap_before

        return {
            "attempt": attempt,
            "scope_unit": scope_meta["unit"],
            "mountinfo_d201": minfo is not None,
            "candidate_sha": sha,
            "check_result_id": result_id,
            "verdict_id": verdict["verdict_id"],
            "pre_stop_pids": len(tracked),
            "attempt_state_after_stop": post_slots["attempt_state"],
            "total_attempts": snap_after["total_attempts"],
        }
    finally:
        if attempt is not None:
            try:
                if not _read_slots_ro(db_path, attempt)["slots_released"]:
                    cli("attempt", "stop", "--id", attempt)
            except Exception:
                pass
            try:
                handle = runner.handle_for(attempt)
                if handle and runner.inspect(handle).get("status") not in _TERMINAL_STATUSES:
                    runner.cancel(handle)
            except Exception:
                pass
        _cleanup_scope_and_pids(scope_meta.get("cgroup_fs"), tracked)


# ---------------------------------------------------------------------------
# Preserved existing non-live unit fixtures
# ---------------------------------------------------------------------------

def test_ac_l4_coordinator_check_rejects_bad_candidate(tmp_path):
    candidate = tmp_path / "canary.py"
    candidate.write_text("def add(a, b): return 5\n")
    assert subprocess.run(CANARY_CHECK, cwd=tmp_path, capture_output=True).returncode != 0
    candidate.write_text("def add(a, b): return a + b\n")
    assert subprocess.run(CANARY_CHECK, cwd=tmp_path, capture_output=True).returncode == 0


def test_ac_l3_rate_limit_detection():
    assert RATE_LIMIT.search("Provider rate-limited the request")
    assert RATE_LIMIT.search("HTTP 429: Too Many Requests")
    assert not RATE_LIMIT.search("worker is preparing a candidate")


def test_ac_l3_dead_worker_fails_with_log_tail(tmp_path):
    class DeadRunner:
        def handle_for(self, attempt): return "handle"
        def inspect(self, handle): return {"status": "exited"}
    log = tmp_path / "attempt.log"
    log.write_text("\n".join(str(i) for i in range(25)))
    with pytest.raises(pytest.fail.Exception, match="worker exited without a candidate ref") as exc:
        assert_worker_running(DeadRunner(), "attempt", log)
    assert "\n4\n" not in str(exc.value)
    assert "\n5\n" in str(exc.value)


# ---------------------------------------------------------------------------
# AC-S1 Unit Tests
# ---------------------------------------------------------------------------

@pytest.mark.unit
def test_ac_s1_unit_d201_mount_policy(tmp_path):
    """AC-S1 / D-201 / M16-A1: host / is ro-bound (not absent), repos & HOME are
    tmpfs-masked, and pre-D-201 ro ~/.local/share/devin/cli shadowed rw access."""
    home = tmp_path / "home"
    ro, rw = _d201_paths(home)
    cwd = tmp_path / "data" / "workdirs" / "att-1"
    inbox = tmp_path / "data" / "inbox" / "att-1.git"
    repos = tmp_path / "data" / "repos"
    for d in (*ro, *rw, cwd, inbox, repos):
        os.makedirs(d, exist_ok=True)

    runner = LocalRunner(str(tmp_path / "data" / "local-runner.json"))
    argv = runner._sandbox_argv(
        bwrap="/usr/bin/bwrap", cwd=str(cwd), cwd_present=True,
        inbox=str(inbox), env={"HOME": str(home)}, packet_file=None,
        sandbox_ro=ro, sandbox_rw=rw,
    )
    pairs2 = [argv[i:i + 2] for i in range(len(argv) - 1)]
    triples = [argv[i:i + 3] for i in range(len(argv) - 2)]
    assert argv[0] == "/usr/bin/bwrap"
    for tok2 in (["--tmpfs", "/tmp"], ["--dev", "/dev"], ["--proc", "/proc"],
                 ["--tmpfs", str(repos)], ["--tmpfs", str(home)], ["--remount-ro", str(home)]):
        assert tok2 in pairs2
    assert ["--ro-bind", "/", "/"] in triples
    assert ["--ro-bind", ro[0], ro[0]] in triples
    # Order invariants hold with or without M22-NS namespace flags (--unshare-pid/--unshare-ipc).
    idx_root = triples.index(["--ro-bind", "/", "/"])
    idx_repos = pairs2.index(["--tmpfs", str(repos)])
    idx_home_mask = pairs2.index(["--tmpfs", str(home)])
    idx_home_ro = pairs2.index(["--remount-ro", str(home)])
    idx_ro = triples.index(["--ro-bind", ro[0], ro[0]])
    assert idx_root < idx_repos < idx_ro
    assert idx_root < idx_home_mask < idx_ro < idx_home_ro
    for rw_dir in (*rw, str(cwd), str(inbox)):
        assert ["--bind", rw_dir, rw_dir] in triples
        idx_rw = triples.index(["--bind", rw_dir, rw_dir])
        assert idx_home_mask < idx_rw
        if rw_dir.startswith(str(home) + os.sep):
            assert idx_rw < idx_home_ro

    # Mutation / pre-D-201 bug: ro devin/cli sorts deeper after rw ~/.local/share/devin.
    bad_ro = [os.path.join(str(home), ".local", "share", "devin", "cli")]
    bad_argv = runner._sandbox_argv(
        bwrap="/usr/bin/bwrap", cwd=str(cwd), cwd_present=True,
        inbox=str(inbox), env={"HOME": str(home)}, packet_file=None,
        sandbox_ro=bad_ro, sandbox_rw=rw,
    )
    bad_triples = [bad_argv[i:i + 3] for i in range(len(bad_argv) - 2)]
    assert bad_triples.index(["--ro-bind", bad_ro[0], bad_ro[0]]) > bad_triples.index(["--bind", rw[1], rw[1]])


@pytest.mark.unit
def test_ac_s1_unit_liveness_and_rate_limit_never_read_logs(env, tmp_path, monkeypatch):
    """AC-S1 / M16-F3: live liveness, candidate wait, and non-log rate-limit
    helpers never open <data>/logs/*.log or auth files, distinguish structured
    quota evidence from uncertainty, and handle push-then-exit safely."""
    home, _, rw = _setup_d201_home(tmp_path, monkeypatch)
    auth_file = os.path.realpath(os.path.join(rw[0], "auth.json"))
    with open(auth_file, "w") as f:
        f.write('{"token": "AUTH_SECRET_TOKEN"}\n')
    log_dir = os.path.join(env.data_dir, "logs")
    os.makedirs(log_dir, exist_ok=True)
    secret_log = os.path.realpath(os.path.join(log_dir, "att-secret.log"))
    with open(secret_log, "w") as f:
        f.write("SECRET_LOG_TOKEN\nHTTP 429 Too Many Requests\n")

    _install_no_secret_read_guard(monkeypatch, (secret_log, auth_file))
    make_account(env, "acct-log", grants=[("p1", "worker", "local")])
    make_task(env, "t-log", selector=exact("acct-log"), backend="local")
    env.conn.execute(
        "INSERT INTO attempts (attempt_id, project_id, task_id, task_revision,"
        " role, backend, account_id, state, created_at, updated_at)"
        " VALUES ('att-secret', 'p1', 't-log', 1, 'worker', 'local',"
        " 'acct-log', 'running', '0', '0')"
    )

    class StubRunner:
        def __init__(self, status, extra=None):
            self._status, self._extra = status, extra or {}
        def handle_for(self, attempt): return "local-att-secret" if attempt == "att-secret" else None
        def inspect(self, handle): return {"status": self._status, "pid": 12345}
        def _load(self): return {"handles": {"local-att-secret": {"attempt_id": "att-secret", **self._extra}}}

    db_path = os.path.join(env.data_dir, "scopepilot.db")
    assert_worker_running_no_log(StubRunner("running"), "att-secret", db_path=db_path)

    with pytest.raises(pytest.fail.Exception) as exc:
        assert_worker_running_no_log(StubRunner("exited", {"exit_code": 1}),
                                     "att-secret", db_path=db_path)
    assert "SECRET_LOG_TOKEN" not in str(exc.value)
    assert "AUTH_SECRET_TOKEN" not in str(exc.value)
    assert "rate-limit status uncertain without logs" in str(exc.value)

    # Structured handle quota and DB event quota skip without touching logs.
    with pytest.raises(pytest.skip.Exception, match="runner-handle"):
        assert_worker_running_no_log(
            StubRunner("exited", {"error_class": "quota"}), "att-secret", db_path=db_path)

    with tx(env.conn):
        env.conn.execute(
            "INSERT INTO events (kind, actor, project_id, attempt_id, payload, created_at)"
            " VALUES ('attempt.failed', 'coordinator', 'p1', 'att-secret', ?, '1')",
            (json.dumps({"detail": "HTTP 429 Too Many Requests"}),),
        )
    with pytest.raises(pytest.skip.Exception, match="event:attempt.failed"):
        assert_worker_running_no_log(StubRunner("exited"), "att-secret", db_path=db_path)

    accounts.set_health(env.conn, "acct-log", "cooldown", cooldown_until=9999.0, now=1.0)
    with pytest.raises(pytest.skip.Exception, match="account-health"):
        assert_worker_running_no_log(StubRunner("exited"), "att-secret", db_path=db_path)

    # Push-then-exit race: candidate ref present in inbox even though runner exited.
    canon, head, seed = make_repo(tmp_path / "race-repo")
    inbox_bare = tmp_path / "inbox.git"
    subprocess.run(["git", "init", "--bare", str(inbox_bare)], check=True, capture_output=True)
    subprocess.run(["git", "-C", seed, "remote", "set-url", "origin", str(inbox_bare)],
                   check=True, capture_output=True)
    subprocess.run(["git", "-C", seed, "push", "origin",
                    f"HEAD:{gitops.attempt_ref('att-secret')}"], check=True, capture_output=True)
    sha = _wait_for_candidate_no_log(
        lambda *a: {"attempts": [{"attempt_id": "att-secret"}]},
        StubRunner("exited"), "att-secret", canon=canon, inbox=inbox_bare,
        db_path=db_path, timeout=5.0, poll=0.01,
    )
    assert sha == head

    # Subprocess secrecy guard blocks reading worker logs or auth files via child commands.
    with pytest.raises(AssertionError, match="forbidden log path in subprocess"):
        subprocess.run(["cat", secret_log], capture_output=True, text=True)
    with pytest.raises(AssertionError, match="forbidden auth path in subprocess"):
        subprocess.run(["cat", auth_file], capture_output=True, text=True)
    with pytest.raises(AssertionError, match="forbidden secret/log command in subprocess"):
        subprocess.run(f"head -n 1 {shlex.quote(secret_log)}", shell=True, capture_output=True)
    with pytest.raises(AssertionError, match="forbidden auth path in subprocess"):
        subprocess.run([sys.executable, "-c", f"open({auth_file!r}).read()"], capture_output=True)


@pytest.mark.unit
def test_ac_live_unit_single_provider_launch_budget_and_d201_contract(env, tmp_path):
    """AC-LIVE / D-233 spend & stay-alive contract: enforces at most one provider
    launch per test invocation, rejects provider stop-probes, and ensures the W3
    task prompt instructs the provider to push candidate then remain alive until stopped."""
    assert _is_provider_launcher("devin --model swe-2-1-high --print {packet}")
    assert _is_provider_launcher("/home/u/.local/bin/devin --print {packet}")
    assert not _is_provider_launcher(f"{_WORKER_PYTHON} -c 'print(1)'")

    budget = _ProviderLaunchBudget(max_launches=1)
    budget.claim_provider_launch("devin-canary", "devin --model swe-2-1-high --print {packet}")
    with pytest.raises(AssertionError, match="provider launch budget exceeded"):
        budget.claim_provider_launch("devin-canary-2", "devin --print {packet}")
    budget.assert_non_provider_launcher(
        "local-stub", f"{_WORKER_PYTHON} -c 'import time; time.sleep(1)'")
    with pytest.raises(AssertionError, match="must not invoke a provider"):
        budget.assert_non_provider_launcher("local-stub", "devin --print {packet}")

    assert "push the candidate" in _W3_TASK_GOAL.lower()
    assert "remain alive" in _W3_TASK_GOAL.lower()
    assert "stops your attempt" in _W3_TASK_GOAL.lower()
    prompt_text = scheduler._prompt({
        "task_id": "canary-task", "task_revision": 1, "project_id": "canary",
        "goal_revision": "G1", "milestone_revision": "M1", "role": "worker",
        "outcome_id": "O1", "outcome": _W3_TASK_GOAL,
        "base_sha": "0" * 40, "allowed_paths": ["canary.py", "tests/test_canary.py"],
        "criterion_ids": ["AC-add"],
        "candidate_ref": "refs/scopepilot/attempts/att-1/candidate",
    })
    assert _W3_TASK_GOAL in prompt_text


def _fake_provider_diag(attempt_id, *, exit_code=1, outcome=quota.UNKNOWN,
                        auth="unknown", startup="exited-error", lines=None,
                        state="exited", error=None, available=True):
    input_source = _CAPTURE_CLASSIFIER if outcome != quota.UNKNOWN else "unavailable"
    return {
        "schema": LOCAL_PROVIDER_DIAG_SCHEMA,
        "attempt_id": attempt_id,
        "available": available,
        "state": state,
        "provider_exit_code": exit_code,
        "provider_exit_code_status": "observed" if exit_code is not None else "not-exited-or-unavailable",
        "quota_classifier": {
            "classifier": _CAPTURE_CLASSIFIER,
            "outcome": outcome,
            "rate_limited": outcome == quota.QUOTA,
            "input_source": input_source,
        },
        "auth_classification": auth,
        "startup_classification": startup,
        "stderr_tail_sanitized": list(lines or []),
        "capture": {
            "max_tail_lines": 20,
            "max_line_bytes": 2000,
            "stderr_truncated": False,
            "stderr_lines_seen": len(lines or []),
            "stdout_bytes": 0,
            "stderr_bytes": 0,
            "stdout_eof": True,
            "stderr_eof": True,
        },
        "diagnostic_path": f"/data/local-diagnostics/{attempt_id}.json",
        **({"error": error} if error is not None else {}),
    }


class _FakeProviderDiagnosticRunner:
    def __init__(self, diag):
        self.diag = diag
        self.read_attempts = []

    def read_provider_diagnostic(self, attempt_id):
        self.read_attempts.append(attempt_id)
        return self.diag


@pytest.mark.unit
def test_d243_unit_fake_provider_diag_redaction_tail_and_quota(tmp_path):
    """D-243 fake-provider diagnostics: the outcome uses the shared structured
    LocalRunner interface, re-bounds/re-redacts even valid-shaped input, keeps
    the capture-time quota result, and records the exact W3 failure stage."""
    first_secret = "FIRST_AUTH_SECRET_D243"
    noise_secret = "NOISE_SECRET_D243"
    tail_secret = "TAIL_SECRET_D243"
    hostile_secret = "HOSTILE_DIAG_SECRET_D243"
    lines = [f"authentication failed {first_secret}"]
    lines.extend(f"noise {noise_secret}" for _ in range(19))
    lines.append(f"HTTP 429 Too Many Requests {tail_secret}")
    assert len(lines) == 21
    lines[1] = f"{hostile_secret} HTTP 429"
    diag = _fake_provider_diag(
        "att-d243", exit_code=17, outcome=quota.QUOTA,
        auth="no-auth-evidence", startup="exited-error", lines=lines)
    diag["state"] = f"exfiltrate {hostile_secret}"
    runner = _FakeProviderDiagnosticRunner(diag)

    outcome_path = tmp_path / "outcome" / _LIVE_OUTCOME_NAME
    recorder = _LiveOutcomeRecorder(
        outcome_path, provider_account_id="fake-acct",
        provider_name="fake", harness="local")
    recorder.begin("launch")
    recorder.mark("launch", attempt="att-d243")
    recorder.set_attempt("att-d243", runner)
    recorder.begin("candidate")
    recorder.note_exception(RuntimeError(f"boom {hostile_secret}"))
    recorder.write()

    assert runner.read_attempts == ["att-d243"]
    outcome_text = outcome_path.read_text()
    for secret in (first_secret, noise_secret, tail_secret, hostile_secret):
        assert secret not in outcome_text
    outcome = json.loads(outcome_text)
    assert outcome["schema"] == _LIVE_OUTCOME_SCHEMA
    assert outcome["provider_diagnostic_available"] is True
    assert outcome["provider_diagnostic_state"] == "supervisor-error"
    assert outcome["provider_diagnostic_path"] == "/data/local-diagnostics/att-d243.json"
    assert outcome["provider_exit_code"] == 17
    assert outcome["provider_exit_code_status"] == "observed"
    assert outcome["quota_classifier"] == {
        "classifier": _CAPTURE_CLASSIFIER,
        "outcome": quota.QUOTA,
        "rate_limited": True,
        "input_source": _CAPTURE_CLASSIFIER,
    }
    assert outcome["auth_classification"] == "no-auth-evidence"
    assert outcome["startup_classification"] == "exited-error"
    assert outcome["stage_reached"] == "launch"
    assert outcome["failure_stage"] == "candidate"
    assert outcome["terminal_result"] == "failed"
    assert len(outcome["stderr_tail_sanitized"]) == 20
    assert not any("authentication failed" in line
                   for line in outcome["stderr_tail_sanitized"]), (
        "host-side bounding must drop the first of 21 diagnostic lines")
    assert outcome["stderr_tail_sanitized"][0] == "http 429 <redacted>"
    assert outcome["capture"]["max_tail_lines"] == 20
    assert any("state was absent or untrusted" in item for item in outcome["limitations"])
    assert oct(outcome_path.stat().st_mode & 0o777) == "0o600"


@pytest.mark.unit
@pytest.mark.parametrize(("completed", "failing"), [
    ("launch", "candidate"),
    ("candidate", "submission"),
    ("submission", "check"),
    ("check", "verdict"),
    ("verdict", "stop"),
])
def test_d243_unit_outcome_failure_stage_matrix(tmp_path, completed, failing):
    """D-243 failure-stage matrix: every partial W3 stage chain is explicit in
    the outcome file, with auth/startup classification but no raw secret."""
    secret = f"STAGE_SECRET_{completed.upper()}"
    diag = _fake_provider_diag(
        "att-d243-stage", exit_code=1, outcome=quota.AUTH,
        auth="auth", startup="exited-error",
        lines=[f"authentication failed {secret}"])
    runner = _FakeProviderDiagnosticRunner(diag)
    outcome_path = tmp_path / f"outcome-{completed}.json"
    recorder = _LiveOutcomeRecorder(
        outcome_path, provider_account_id="fake-acct",
        provider_name="fake", harness="local")
    for stage in _OUTCOME_STAGE_ORDER:
        recorder.begin(stage)
        recorder.mark(stage)
        if stage == completed:
            break
    recorder.set_attempt("att-d243-stage", runner)
    recorder.begin(failing)
    recorder.note_exception(RuntimeError(f"boom {secret}"))
    recorder.write()

    outcome_text = outcome_path.read_text()
    assert secret not in outcome_text
    outcome = json.loads(outcome_text)
    assert outcome["stage_reached"] == completed
    assert outcome["failure_stage"] == failing
    assert outcome["terminal_result"] == "failed"
    assert outcome["stages"][completed]["reached"] is True
    assert outcome["stages"][failing]["reached"] is False
    assert outcome["auth_classification"] == "auth"
    assert outcome["startup_classification"] == "exited-error"
    assert outcome["quota_classifier"]["outcome"] == quota.AUTH
    assert outcome["quota_classifier"]["rate_limited"] is False
    assert outcome["stderr_tail_sanitized"] == ["authentication failed <redacted>"]


@pytest.mark.unit
@pytest.mark.parametrize("interface", ["missing-diag", "missing-interface"])
def test_d243_unit_outcome_missing_diag_fails_closed_with_limitation(tmp_path, interface):
    """D-243 fail-closed path: without safe diagnostics the outcome is UNKNOWN,
    never an invented provider status, and carries the exact log-free limitation."""
    if interface == "missing-diag":
        runner = _FakeProviderDiagnosticRunner(_fake_provider_diag(
            "att-missing-diag", exit_code=None, outcome=quota.UNKNOWN,
            auth="unknown", startup="unknown", state="unavailable",
            error="missing", available=False))
    else:
        runner = object()
    outcome_path = tmp_path / f"outcome-{interface}.json"
    recorder = _LiveOutcomeRecorder(
        outcome_path, provider_account_id="fake-acct",
        provider_name="fake", harness="local")
    recorder.begin("launch")
    recorder.mark("launch", attempt="att-missing-diag")
    recorder.set_attempt("att-missing-diag", runner)
    recorder.begin("candidate")
    recorder.note_exception(RuntimeError("candidate timeout"))
    recorder.write()

    outcome = json.loads(outcome_path.read_text())
    assert outcome["provider_exit_code"] is None
    assert outcome["provider_exit_code_status"] == "not-exited-or-unavailable"
    assert outcome["provider_diagnostic_state"] == "unavailable"
    assert outcome["quota_classifier"]["outcome"] == quota.UNKNOWN
    assert outcome["quota_classifier"]["rate_limited"] is False
    assert outcome["quota_classifier"]["input_source"] == "unavailable"
    assert outcome["auth_classification"] == "unknown"
    assert outcome["startup_classification"] == "unknown"
    assert outcome["terminal_result"] == "failed"
    assert outcome["failure_stage"] == "candidate"
    assert any("forbidden raw worker logs" in item for item in outcome["limitations"])
    if interface == "missing-diag":
        assert any("structured provider diagnostic unavailable (missing)" in item
                   for item in outcome["limitations"])
    else:
        assert any("diagnostic interface is unavailable" in item
                   for item in outcome["limitations"])


@pytest.mark.unit
def test_ac_live_unit_bound_check_and_verdict_fail_closed(env, tmp_path, monkeypatch):
    """AC-LIVE / D-233 bound-check, verdict & T1 inbox-hook threats:
    - _fetch_candidate_from_inbox passes -c core.hooksPath=/dev/null (planted hooks never run).
    - Bad candidate fails SHA-bound check and blocks PASS verdict.
    - Out-of-scope candidate rejects verification and blocks PASS verdict.
    - Wrong candidate_sha or missing criterion evidence rejects PASS verdict; matching SHA passes.
    """
    if _BWRAP is None:
        monkeypatch.setenv("SCOPEPILOT_VERIFIER_SANDBOX", "off")
    canon, head, seed = make_repo(tmp_path / "repo")
    inbox = tmp_path / "inbox.git"
    subprocess.run(["git", "init", "--bare", str(inbox)], check=True, capture_output=True)

    # T1: planted hooks in worker-writable inbox and isolated fetch target must never execute.
    hook_canon, hook_head, hook_seed = make_repo(tmp_path / "hook-repo")
    hook_inbox = tmp_path / "hook-inbox.git"
    subprocess.run(["git", "init", "--bare", str(hook_inbox)], check=True, capture_output=True)
    hook_ref = gitops.attempt_ref("att-hook")
    subprocess.run(["git", "-C", hook_seed, "push", str(hook_inbox), f"HEAD:{hook_ref}"],
                   check=True, capture_output=True)
    hook_marker = tmp_path / "hook-ran"
    for repo_dir in (hook_canon, str(hook_inbox)):
        for hook_name in ("reference-transaction", "post-update", "pre-receive", "update"):
            hook_path = os.path.join(repo_dir, "hooks", hook_name)
            os.makedirs(os.path.dirname(hook_path), exist_ok=True)
            with open(hook_path, "w") as f:
                f.write(f"#!/bin/sh\ntouch {shlex.quote(str(hook_marker))}\nexit 1\n")
            os.chmod(hook_path, 0o755)
    assert _fetch_candidate_from_inbox(hook_canon, hook_inbox, hook_ref) == hook_head
    assert not hook_marker.exists(), "planted hook executed despite core.hooksPath=/dev/null"

    from scopepilot import verifier
    scheduler.ensure_worker_slots(env.conn, 1)
    make_account(env, "acct-w3", grants=[("p1", "worker", "fake")])
    verifier.define_check(
        env.conn, project_id="p1", check_id="pytest-canary", version=1,
        argv=CANARY_CHECK, repo_path=canon, now=env.clock.now(),
    )
    make_task(
        env, "canary-task", selector=exact("acct-w3"), backend="fake",
        base_sha=head, allowed_paths=["canary.py", "tests/test_canary.py"],
        checks=["pytest-canary@1"], criteria=["AC-add"],
    )

    def _run_attempt(files):
        env.clock.advance(1)
        [attempt_id] = scheduler.dispatch_pass(
            env.conn, "p1", {"fake": env.runner}, now=env.clock.now(),
        )["launched"]
        subprocess.run(["git", "-C", seed, "checkout", "-B", f"br-{attempt_id}", head],
                       check=True, capture_output=True)
        for rel, content in files.items():
            p = os.path.join(seed, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write(content)
        subprocess.run(["git", "-C", seed, "add", "-A"], check=True, capture_output=True)
        subprocess.run(["git", "-C", seed, "-c", "user.email=t@t", "-c", "user.name=t",
                        "commit", "-m", attempt_id], check=True, capture_output=True)
        sha = subprocess.check_output(["git", "-C", seed, "rev-parse", "HEAD"], text=True).strip()
        ref = gitops.attempt_ref(attempt_id)
        subprocess.run(["git", "-C", seed, "push", str(inbox), f"HEAD:{ref}"],
                       check=True, capture_output=True)
        assert _fetch_candidate_from_inbox(canon, inbox, ref) == sha
        return attempt_id, sha

    # 1. Failing check candidate
    att_bad, bad_sha = _run_attempt({
        "canary.py": "def add(a, b): return 5\n",
        "tests/test_canary.py": "def test_add(): assert True\n",
    })
    scheduler.submit_candidate(
        env.conn, attempt_id=att_bad, candidate_sha=bad_sha,
        idempotency_key="k-bad", now=env.clock.now(),
    )
    ver_bad = gates.verify_submission(
        env.conn, canonical_repo=canon, workdirs_dir=str(tmp_path / "wd"),
        attempt_id=att_bad, now=env.clock.now(),
    )
    assert ver_bad["problems"] == ["check-failed:pytest-canary@1"]
    row_bad = env.conn.execute(
        "SELECT sha, exit_status FROM check_results WHERE result_id=?",
        (ver_bad["check_results"][0],),
    ).fetchone()
    assert tuple(row_bad) == (bad_sha, 1)
    with pytest.raises(Conflict, match="not awaiting verdict"):
        gates.record_verdict(
            env.conn, review_job_id="rj-1", gate="task", project_id="p1",
            subject_revision="canary-task-r1", criteria_revision="1",
            verdict="PASS", candidate_sha=bad_sha,
            criterion_evidence={"AC-add": ver_bad["check_results"]}, now=env.clock.now(),
        )

    # 2. Out-of-scope candidate
    att_oos, oos_sha = _run_attempt({
        "canary.py": "def add(a, b): return a + b\n",
        "extra.py": "x = 1\n",
    })
    scheduler.submit_candidate(
        env.conn, attempt_id=att_oos, candidate_sha=oos_sha,
        idempotency_key="k-oos", now=env.clock.now(),
    )
    ver_oos = gates.verify_submission(
        env.conn, canonical_repo=canon, workdirs_dir=str(tmp_path / "wd"),
        attempt_id=att_oos, now=env.clock.now(),
    )
    assert ver_oos["problems"] == ["out-of-scope:extra.py"]
    assert ver_oos["check_results"] == []

    # 3. Good candidate with SHA/evidence mismatch rejection followed by PASS verdict
    att_good, good_sha = _run_attempt({
        "canary.py": "def add(a, b): return a + b\n",
        "tests/test_canary.py": "import canary\ndef test_add(): assert canary.add(2, 3) == 5\n",
    })
    scheduler.submit_candidate(
        env.conn, attempt_id=att_good, candidate_sha=good_sha,
        idempotency_key="k-good", now=env.clock.now(),
    )
    ver_good = gates.verify_submission(
        env.conn, canonical_repo=canon, workdirs_dir=str(tmp_path / "wd"),
        attempt_id=att_good, now=env.clock.now(),
    )
    assert ver_good["problems"] == []
    assert len(ver_good["check_results"]) == 1
    row_good = env.conn.execute(
        "SELECT sha, exit_status FROM check_results WHERE result_id=?",
        (ver_good["check_results"][0],),
    ).fetchone()
    assert tuple(row_good) == (good_sha, 0)

    with pytest.raises(Conflict, match="verdict SHA does not match"):
        gates.record_verdict(
            env.conn, review_job_id="rj-2", gate="task", project_id="p1",
            subject_revision="canary-task-r1", criteria_revision="1",
            verdict="PASS", candidate_sha=bad_sha,
            criterion_evidence={"AC-add": ver_good["check_results"]}, now=env.clock.now(),
        )
    with pytest.raises(Conflict, match="PASS lacks evidence"):
        gates.record_verdict(
            env.conn, review_job_id="rj-2", gate="task", project_id="p1",
            subject_revision="canary-task-r1", criteria_revision="1",
            verdict="PASS", candidate_sha=good_sha,
            criterion_evidence={}, now=env.clock.now(),
        )
    vid = gates.record_verdict(
        env.conn, review_job_id="rj-2", gate="task", project_id="p1",
        subject_revision="canary-task-r1", criteria_revision="1",
        verdict="PASS", candidate_sha=good_sha,
        criterion_evidence={"AC-add": ver_good["check_results"]}, now=env.clock.now(),
    )
    assert vid
    assert env.conn.execute(
        "SELECT status FROM tasks WHERE task_id='canary-task' AND task_revision=1"
    ).fetchone()[0] == "approved"


@pytest.mark.unit
def test_ac_s1_unit_scope_naming_and_release_ordering_guard():
    """AC-S1 / D-228: adapts to sp-att-<id> scope metadata and catches mutations
    that release slots before scope death or stop an already-exited worker."""
    class MockRunner:
        def __init__(self, row, inspect_extra=None):
            self._row, self._inspect = row, inspect_extra or {}
        def handle_for(self, aid): return f"local-{aid}"
        def _load(self): return {"handles": {f"local-{self._row['attempt_id']}": self._row}}
        def inspect(self, handle): return {"status": "running", "pid": -1, **self._inspect}

    meta = _resolve_scope(MockRunner({
        "attempt_id": "a1", "scope_unit": "sp-att-a1",
        "cgroup_path": "/user.slice/sp-att-a1.scope",
    }), "a1")
    assert meta["unit"] == "sp-att-a1.scope"
    assert meta["cgroup_fs"] == "/sys/fs/cgroup/user.slice/sp-att-a1.scope"
    assert meta["scoped"] is True
    assert _resolve_scope(MockRunner({"attempt_id": "a2"}), "a2")["scoped"] is False

    pre = {"process_or_scope_live": True, "unit_active": True, "cgroup_pids": [101]}
    pre_slots = {"slots_released": False}
    good = [
        {"ts_ns": 10, "process_or_scope_live": True, "cgroup_empty_or_gone": False, "slots_released": False},
        {"ts_ns": 20, "process_or_scope_live": False, "cgroup_empty_or_gone": True, "slots_released": False},
        {"ts_ns": 30, "process_or_scope_live": False, "cgroup_empty_or_gone": True, "slots_released": True},
    ]
    post = {"process_or_scope_live": False, "cgroup_pids": [], "all_tracked_dead": True, "cgroup_empty_or_gone": True}
    post_slots = {"slots_released": True, "attempt_state": "stopped"}
    _assert_stop_ordering(pre, pre_slots, good, post, post_slots, require_cgroup_scope=True)

    post_slots_submitted = {"slots_released": True, "attempt_state": "submitted"}
    _assert_stop_ordering(
        pre, pre_slots, good, post, post_slots_submitted,
        require_cgroup_scope=True, expected_attempt_state="submitted",
    )
    with pytest.raises(AssertionError):
        _assert_stop_ordering(
            pre, pre_slots, good, post, post_slots,
            require_cgroup_scope=True, expected_attempt_state="submitted",
        )

    bad = [{"ts_ns": 10, "process_or_scope_live": True, "cgroup_empty_or_gone": False, "slots_released": True}]
    with pytest.raises(AssertionError, match="slots released while scope"):
        _assert_stop_ordering(pre, pre_slots, bad, post, post_slots, require_cgroup_scope=True)

    dead_pre = {"process_or_scope_live": False, "unit_active": False, "cgroup_pids": []}
    with pytest.raises(AssertionError, match="not alive before stop"):
        _assert_stop_ordering(dead_pre, pre_slots, good, post, post_slots, require_cgroup_scope=True)


@pytest.mark.unit
def test_ac_s1_unit_pre_submit_fence_and_same_submitted_attempt_stop(
        env, tmp_path, monkeypatch, capsys):
    """AC-S1 + M22-SUBMISSION-SCOPE unit test:
    - Stopping before submit kills/cancels the running local attempt, releases
      slots, bumps the fence, and makes subsequent submit_candidate fail with
      FenceError (and verify_submission fail with NotFound).
    - Submitting while a local worker is still running preserves state='submitted'
      and HOLDS both account_slots and worker_slots so a queued task is blocked
      on capacity, while submission verify and PASS gate verdict succeed.
    - Calling CLI attempt stop on that SAME submitted/approved attempt cancels
      the worker BEFORE release_slots, frees both slots, and preserves
      attempts.state == 'submitted', submission receipt, SHA, verdict, fence,
      and tasks.status == 'approved' (plus idempotent repeat stop).
    """
    from scopepilot.runners import FakeRunner

    if _BWRAP is None:
        monkeypatch.setenv("SCOPEPILOT_VERIFIER_SANDBOX", "off")

    canon, head, seed = make_repo(tmp_path / "repo")
    canon_dir = os.path.join(env.data_dir, "repos", "p1.git")
    os.makedirs(os.path.dirname(canon_dir), exist_ok=True)
    shutil.copytree(canon, canon_dir)

    local_runner = FakeRunner(os.path.join(env.data_dir, "local-runner.json"))
    monkeypatch.setattr(
        scheduler, "_observe_scope_state",
        lambda rec: ({"running": "live", "cancelled": "gone"}.get(
            rec.get("status"), "ambiguous"), {}),
    )
    events_order = []
    orig_cancel = local_runner.cancel

    def tracked_cancel(handle):
        events_order.append(("cancel", handle))
        return orig_cancel(handle)

    monkeypatch.setattr(local_runner, "cancel", tracked_cancel)

    def stop_runner_factory(state_path):
        r = FakeRunner(state_path)
        orig = r.cancel

        def _spy_cancel(handle):
            events_order.append(("cancel", handle))
            return orig(handle)

        r.cancel = _spy_cancel
        return r

    from scopepilot import cli as cli_module
    monkeypatch.setattr(cli_module, "_attempt_runner", lambda conn, aid, runners: local_runner)

    make_account(env, "acct-pre", grants=[("p1", "worker", "local")])
    make_account(env, "acct-post", grants=[("p1", "worker", "local")])
    verifier.define_check(
        env.conn, project_id="p1", check_id="pytest-canary", version=1,
        argv=CANARY_CHECK, repo_path=canon_dir, now=env.clock.now(),
    )
    make_task(
        env, "t-pre", selector=exact("acct-pre"), backend="local",
        base_sha=head, allowed_paths=["canary.py", "tests/test_canary.py"],
        checks=["pytest-canary@1"], criteria=["AC-add"],
    )

    def _push_good(aid):
        inbox = os.path.join(env.data_dir, "inbox", f"{aid}.git")
        subprocess.run(["git", "init", "--bare", inbox], check=True, capture_output=True)
        subprocess.run(["git", "-C", seed, "checkout", "-B", f"br-{aid}", head],
                       check=True, capture_output=True)
        (Path(seed) / "canary.py").write_text("def add(a, b): return a + b\n")
        tests_dir = Path(seed) / "tests"
        tests_dir.mkdir(exist_ok=True)
        (tests_dir / "test_canary.py").write_text(
            "import canary\ndef test_add(): assert canary.add(2, 3) == 5\n"
        )
        subprocess.run(["git", "-C", seed, "add", "-A"], check=True, capture_output=True)
        subprocess.run(["git", "-C", seed, "-c", "user.name=t", "-c", "user.email=t@t",
                        "commit", "-m", aid], check=True, capture_output=True)
        sha = subprocess.check_output(["git", "-C", seed, "rev-parse", "HEAD"], text=True).strip()
        subprocess.run(["git", "-C", seed, "push", inbox, f"HEAD:{gitops.attempt_ref(aid)}"],
                       check=True, capture_output=True)
        return sha

    # 1. Stop BEFORE submit kills runner, releases slots, and blocks submission/verify.
    [att_pre] = scheduler.dispatch_pass(
        env.conn, "p1", {"local": local_runner}, now=env.clock.now(),
    )["launched"]
    pre_sha = _push_good(att_pre)
    assert local_runner.inspect(f"fake-{att_pre}")["status"] == "running"
    capsys.readouterr()
    assert cli_main(["--data-dir", env.data_dir, "attempt", "stop", "--id", att_pre]) == 0
    stop_pre_out = json.loads(capsys.readouterr().out)
    assert stop_pre_out == {"attempt_id": att_pre, "state": "stopped"}
    assert events_order == [("cancel", f"fake-{att_pre}")]
    assert attempt_row(env, att_pre)["state"] == "stopped"
    assert local_runner.inspect(f"fake-{att_pre}")["status"] == "cancelled"
    assert free_account_slots(env, "acct-pre") == 1
    assert task_row(env, "t-pre")["status"] == "eligible"

    with pytest.raises(FenceError, match="stopped"):
        scheduler.submit_candidate(
            env.conn, attempt_id=att_pre, candidate_sha=pre_sha,
            idempotency_key="k-pre-after-stop", now=env.clock.now(),
        )
    with pytest.raises(NotFound, match="submitted attempt"):
        gates.verify_submission(
            env.conn, canonical_repo=canon_dir,
            workdirs_dir=os.path.join(env.data_dir, "workdirs"),
            attempt_id=att_pre, now=env.clock.now(),
        )

    env.conn.execute("UPDATE tasks SET status='closed' WHERE task_id='t-pre'")
    events_order.clear()

    # 2. Submit while running -> holds slots across verify & PASS verdict ->
    #    attempt stop on that SAME submitted/approved attempt cancels BEFORE release.
    scheduler.ensure_worker_slots(env.conn, 1)
    make_task(
        env, "t-post", selector=exact("acct-post"), backend="local",
        base_sha=head, allowed_paths=["canary.py", "tests/test_canary.py"],
        checks=["pytest-canary@1"], criteria=["AC-add"],
    )
    make_task(
        env, "t-queued", selector=exact("acct-post"), backend="local",
        base_sha=head, allowed_paths=["canary.py"],
        checks=["pytest-canary@1"], criteria=["AC-add"],
    )
    env.clock.advance(1)
    [att_post] = scheduler.dispatch_pass(
        env.conn, "p1", {"local": local_runner}, now=env.clock.now(),
    )["launched"]
    post_sha = _push_good(att_post)
    assert local_runner.inspect(f"fake-{att_post}")["status"] == "running"

    assert cli_main([
        "--data-dir", env.data_dir, "attempt", "submit",
        "--id", att_post, "--candidate", post_sha, "--idempotency-key", "k-post",
    ]) == 0
    capsys.readouterr()
    assert attempt_row(env, att_post)["state"] == "submitted"
    assert free_account_slots(env, "acct-post") == 0
    assert local_runner.inspect(f"fake-{att_post}")["status"] == "running"

    assert cli_main([
        "--data-dir", env.data_dir, "submission", "verify",
        "--attempt", att_post, "--project", "p1",
    ]) == 0
    ver_out = json.loads(capsys.readouterr().out)
    assert ver_out["problems"] == [] and len(ver_out["check_results"]) == 1

    assert cli_main([
        "--data-dir", env.data_dir, "gate", "verdict",
        "--review-job", "rj-post", "--gate", "task", "--project", "p1",
        "--subject", "t-post-r1", "--criteria-rev", "1", "--verdict", "PASS",
        "--candidate-sha", post_sha,
        "--evidence", json.dumps({"AC-add": ver_out["check_results"]}),
    ]) == 0
    capsys.readouterr()
    assert task_row(env, "t-post")["status"] == "approved"
    assert free_account_slots(env, "acct-post") == 0

    blocked = scheduler.dispatch_pass(
        env.conn, "p1", {"local": local_runner}, now=env.clock.now(),
    )
    assert blocked["launched"] == []
    assert ("t-queued", "capacity-full") in blocked["waiting"]

    sub_before = tuple(env.conn.execute(
        "SELECT submission_id, candidate_sha, fence FROM submissions WHERE attempt_id=?",
        (att_post,),
    ).fetchone())
    verdict_before = tuple(env.conn.execute(
        "SELECT verdict_id, verdict, candidate_sha FROM verdicts WHERE subject_revision='t-post-r1'"
    ).fetchone())
    task_fence_before = task_row(env, "t-post")["active_fence"]

    orig_release = scheduler.release_slots

    def spy_release(conn, aid):
        if aid == att_post:
            assert local_runner.inspect(f"fake-{aid}")["status"] == "cancelled"
            events_order.append(("release", aid))
        return orig_release(conn, aid)

    monkeypatch.setattr(scheduler, "release_slots", spy_release)
    events_order.clear()

    assert cli_main(["--data-dir", env.data_dir, "attempt", "stop", "--id", att_post]) == 0
    stop_post_out = json.loads(capsys.readouterr().out)
    assert stop_post_out == {"attempt_id": att_post, "state": "stopped"}
    assert events_order == [("cancel", f"fake-{att_post}"), ("release", att_post)]
    assert attempt_row(env, att_post)["state"] == "submitted"
    assert attempt_row(env, att_post)["fence"] == sub_before[2]
    assert local_runner.inspect(f"fake-{att_post}")["status"] == "cancelled"
    assert free_account_slots(env, "acct-post") == 1
    assert task_row(env, "t-post")["status"] == "approved"
    assert task_row(env, "t-post")["active_fence"] == task_fence_before
    assert tuple(env.conn.execute(
        "SELECT submission_id, candidate_sha, fence FROM submissions WHERE attempt_id=?",
        (att_post,),
    ).fetchone()) == sub_before
    assert tuple(env.conn.execute(
        "SELECT verdict_id, verdict, candidate_sha FROM verdicts WHERE subject_revision='t-post-r1'"
    ).fetchone()) == verdict_before

    # Idempotent repeat stop does not cancel or release again.
    events_order.clear()
    assert cli_main(["--data-dir", env.data_dir, "attempt", "stop", "--id", att_post]) == 0
    capsys.readouterr()
    assert events_order == []
    assert attempt_row(env, att_post)["state"] == "submitted"
    assert task_row(env, "t-post")["status"] == "approved"


@pytest.mark.unit
@pytest.mark.parametrize("exit_stage", ["before_submit", "after_verdict"])
def test_ac_live_unit_w3_early_provider_exit_fails_closed(
        tmp_path, monkeypatch, capsys, exit_stage):
    """AC-LIVE / D-233 unit: if the single provider exits early after pushing
    its candidate (either before attempt submit or between verdict and attempt
    stop), _run_d233_w3_flow MUST fail explicitly as an early-exit limitation
    without faking a second attempt or reading worker logs/auth files."""
    from scopepilot.runners import FakeRunner
    import scopepilot.cli as sp_cli
    import scopepilot.runners as sp_runners

    if _BWRAP is None:
        monkeypatch.setenv("SCOPEPILOT_VERIFIER_SANDBOX", "off")

    home, d201_ro, d201_rw = _setup_d201_home(tmp_path, monkeypatch)
    auth_file = os.path.realpath(os.path.join(d201_rw[0], "auth.json"))
    with open(auth_file, "w") as f:
        f.write('{"token": "UNIT_AUTH_SECRET"}\n')

    data = tmp_path / "data"
    _install_no_secret_read_guard(monkeypatch, [data / "logs", *d201_rw])
    capsys.readouterr()

    state_holder = {"runner": None, "attempt": None, "verdict_seen": False}

    class UnitEarlyExitRunner(FakeRunner):
        def start(self, packet):
            handle = super().start(packet)
            attempt_id = packet["attempt_id"]
            state_holder["attempt"] = attempt_id
            inbox = packet["inbox"]
            os.makedirs(inbox, exist_ok=True)
            if not os.path.exists(os.path.join(inbox, "HEAD")):
                subprocess.run(["git", "init", "--bare", inbox], check=True, capture_output=True)
            work_seed = str(tmp_path / f"push-{attempt_id}")
            subprocess.run(["git", "clone", str(data / "repos" / "canary.git"), work_seed],
                           check=True, capture_output=True)
            (Path(work_seed) / "canary.py").write_text("def add(a, b): return a + b\n")
            (Path(work_seed) / "tests").mkdir(exist_ok=True)
            (Path(work_seed) / "tests" / "test_canary.py").write_text(
                "import canary\ndef test_add(): assert canary.add(2, 3) == 5\n"
            )
            subprocess.run(["git", "-C", work_seed, "add", "-A"], check=True, capture_output=True)
            subprocess.run(["git", "-C", work_seed, "-c", "user.name=P", "-c", "user.email=p@p",
                            "commit", "-m", "cand"], check=True, capture_output=True)
            subprocess.run(["git", "-C", work_seed, "push", inbox,
                            f"HEAD:{packet['candidate_ref']}"], check=True, capture_output=True)
            if exit_stage == "before_submit":
                state = self._load()
                state["handles"][handle]["status"] = "exited"
                self._save(state)
            return handle

        def inspect(self, handle):
            if exit_stage == "after_verdict" and state_holder["verdict_seen"]:
                state = self._load()
                if handle in state["handles"]:
                    state["handles"][handle]["status"] = "exited"
                    self._save(state)
            return super().inspect(handle)

    runner_instance = UnitEarlyExitRunner(str(data / "local-runner.json"))
    state_holder["runner"] = runner_instance
    monkeypatch.setattr(sys.modules[__name__], "LocalRunner", lambda p: runner_instance)
    monkeypatch.setattr(sp_runners, "LocalRunner", lambda p: runner_instance)
    monkeypatch.setattr(sp_cli, "_all_runners",
                        lambda args: {"fake": runner_instance, "local": runner_instance})

    if exit_stage == "after_verdict":
        def _fake_wait_scope(r, aid, **kw):
            minfo = {
                "/": ("ext4", True),
                os.path.realpath(os.path.join(str(data), "repos")): ("tmpfs", False),
                os.path.realpath(str(home)): ("tmpfs", True),
                os.path.realpath(os.path.join(str(data), "workdirs", aid)): ("ext4", False),
                os.path.realpath(os.path.join(str(data), "inbox", f"{aid}.git")): ("ext4", False),
            }
            for p in d201_ro:
                minfo[os.path.realpath(p)] = ("ext4", True)
            for p in d201_rw:
                minfo[os.path.realpath(p)] = ("ext4", False)
            return (
                {"attempt_id": aid, "unit": f"sp-att-{aid}.scope",
                 "cgroup_fs": None, "scoped": True},
                minfo, {999999: ("boot", "1")}, None,
            )

        monkeypatch.setattr(
            sys.modules[__name__], "_wait_for_live_scope_or_candidate", _fake_wait_scope,
        )
        monkeypatch.setattr(
            sys.modules[__name__],
            "_collect_scope_host_pids",
            lambda r, aid, **kw: (kw["scope_meta"], {999999: ("boot", "1")}),
        )
        monkeypatch.setattr(
            sys.modules[__name__],
            "_observe_scope",
            lambda unit, cg_fs, tracked=(), **kw: {
                "ts_ns": time.monotonic_ns(),
                "unit_active": not state_holder["verdict_seen"],
                "unit_gone": state_holder["verdict_seen"],
                "cgroup_pids": [] if state_holder["verdict_seen"] else [999999],
                "cgroup_empty_or_gone": state_holder["verdict_seen"],
                "tracked_states": {},
                "all_tracked_dead": state_holder["verdict_seen"],
                "process_or_scope_live": not state_holder["verdict_seen"],
            },
        )

    def cli(*args):
        rc = cli_main(["--data-dir", str(data), *args])
        captured = capsys.readouterr()
        assert rc == 0, f"{args}: rc={rc}\n{captured.err}\n{captured.out}"
        if args[:2] == ("gate", "verdict"):
            state_holder["verdict_seen"] = True
        return json.loads(captured.out)

    with pytest.raises(pytest.fail.Exception, match="early provider exit"):
        _run_d233_w3_flow(
            data=data, seed=tmp_path / "seed", cli=cli,
            d201_ro=d201_ro, d201_rw=d201_rw, home=str(home),
            provider_account_id="devin-canary", provider_name="cognition",
            harness="devin",
            provider_launcher="devin --model swe-2-1-high --print {packet}",
            is_provider_run=True, candidate_timeout=5.0, candidate_poll=0.01,
            scope_timeout=5.0,
        )

    db_path = str(next(data.glob("*.db")))
    with contextlib.closing(_open_db_ro(db_path)) as db:
        total_attempts = db.execute("SELECT COUNT(*) FROM attempts WHERE project_id='canary'").fetchone()[0]
        verdicts = db.execute("SELECT verdict FROM verdicts WHERE project_id='canary'").fetchall()
    assert total_attempts == 1
    assert [v[0] for v in verdicts] == ["PASS"]


# ---------------------------------------------------------------------------
# AC-S1 Integration Tests
# ---------------------------------------------------------------------------

@pytest.mark.integration
@pytest.mark.skipif(_BWRAP is None, reason="real bwrap integration requires bwrap")
def test_ac_s1_integration_d201_bwrap_actual_mounts(tmp_path, monkeypatch):
    """AC-S1 / D-201 / M16-A1 real bwrap: verify exact authorized mounts and
    filesystem enforcement without reading worker logs."""
    home, ro, rw = _setup_d201_home(tmp_path, monkeypatch)
    (home / "host-secret.txt").write_text("hidden")
    (tmp_path / "host-tmp.txt").write_text("hidden")
    with open(os.path.join(ro[0], "devin-stub"), "w") as f:
        f.write("bin")

    data = tmp_path / "data"
    repos, workdir, inbox = data / "repos" / "canary.git", data / "workdirs" / "att-d201", data / "inbox" / "att-d201.git"
    for d in (repos, workdir, inbox):
        d.mkdir(parents=True)
    (repos / "HEAD").write_text("ref: refs/heads/staging\n")

    host_ro = os.path.abspath(__file__)
    res_path, probe = workdir / "mount_result.json", workdir / "probe.py"
    probe.write_text(f"""\
import json, os
def rd(p):
    try: return ["ok", open(p).read(16)]
    except OSError as e: return ["err", e.errno]
def wr(p):
    try:
        with open(p, "w") as f: f.write("w")
        return "ok"
    except OSError as e: return ["err", e.errno]
out = {{
    "root_rd": rd({host_ro!r}), "root_wr": wr({os.path.join(os.path.dirname(host_ro), '.m22-ro-probe')!r}),
    "tmp_rd": rd({str(tmp_path / 'host-tmp.txt')!r}), "canon_rd": rd({str(repos / 'HEAD')!r}),
    "home_rd": rd({str(home / 'host-secret.txt')!r}), "home_wr": wr({str(home / 'escape')!r}),
    "ro_rd": rd({os.path.join(ro[0], 'devin-stub')!r}), "ro_wr": wr({os.path.join(ro[0], 'new')!r}),
    "rw_wr": [wr(os.path.join(p, "probe")) for p in {rw!r}],
    "cwd_wr": wr({str(workdir / 'cwd-probe')!r}), "inbox_wr": wr({str(inbox / 'inbox-probe')!r}),
    "mountinfo": open("/proc/self/mountinfo").read().splitlines(),
}}
with open({str(res_path)!r}, "w") as f: json.dump(out, f)
""")

    runner = LocalRunner(str(data / "local-runner.json"))
    from helpers import isolated_local_packet
    handle = runner.start(isolated_local_packet(tmp_path, {
        "attempt_id": "att-d201", "task_id": "t-d201", "task_revision": 1,
        "project_id": "canary", "base_sha": "0" * 40, "allowed_paths": [],
        "cwd": str(workdir), "inbox": str(inbox),
        "sandbox_ro_paths": ro, "sandbox_rw_paths": rw,
        "launcher": f"{_WORKER_PYTHON} {probe}",
    }))
    try:
        assert _wait_for_path(str(res_path), timeout=15)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and runner.inspect(handle)["status"] == "running":
            time.sleep(0.05)
    finally:
        if runner.inspect(handle)["status"] == "running":
            runner.cancel(handle)

    res = json.loads(res_path.read_text())
    assert res["root_rd"][0] == "ok" and res["root_wr"][0] == "err"
    assert res["tmp_rd"][0] == "err" and res["canon_rd"][0] == "err"
    assert res["home_rd"][0] == "err" and res["home_wr"][0] == "err"
    assert res["ro_rd"] == ["ok", "bin"] and res["ro_wr"][0] == "err"
    assert all(v == "ok" for v in res["rw_wr"])
    assert res["cwd_wr"] == "ok" and res["inbox_wr"] == "ok"
    _assert_d201_mountinfo(_parse_mountinfo(res["mountinfo"]), data_dir=str(data),
                           home=str(home), cwd=str(workdir), inbox=str(inbox),
                           ro_paths=ro, rw_paths=rw)


@pytest.mark.integration
@pytest.mark.skipif(_BWRAP is None, reason="real bwrap integration requires bwrap")
def test_ac_s1_integration_attempt_stop_kills_live_worker_before_slot_release(
        env, tmp_path, monkeypatch, capsys):
    """AC-S1 / M17-T2-A2 / M16-F3 integration: dispatch a live sandboxed worker
    with a double-forked descendant, spy on scheduler.release_slots during CLI
    attempt stop, prove all captured processes (and cgroup scope when D-228
    is active) are dead/empty BEFORE slots release, and reuse the freed slot."""
    home, ro, rw = _setup_d201_home(tmp_path, monkeypatch)
    canon, head, _ = make_repo(env.tmp_path / "seed")
    canon_dir = os.path.join(env.data_dir, "repos", "p1.git")
    os.makedirs(os.path.dirname(canon_dir), exist_ok=True)
    shutil.copytree(canon, canon_dir)

    tools = tmp_path / "tools"
    tools.mkdir()
    worker_py = tools / "stay_alive.py"
    worker_py.write_text("""\
import os, time
p1 = os.fork()
if p1 == 0:
    os.setsid()
    p2 = os.fork()
    if p2 == 0:
        with open("grandchild.pid", "w") as f: f.write(str(os.getpid()))
        time.sleep(300)
        os._exit(0)
    os._exit(0)
os.waitpid(p1, 0)
with open("worker.pid", "w") as f: f.write(str(os.getpid()))
time.sleep(300)
""")

    scheduler.ensure_worker_slots(env.conn, 1)
    make_account(env, "acct-s1-stop", grants=[("p1", "worker", "local")])
    env.conn.execute(
        "UPDATE accounts SET launcher=?, sandbox_ro_paths=?, sandbox_rw_paths=?"
        " WHERE account_id='acct-s1-stop'",
        (f"{_WORKER_PYTHON} {worker_py}", json.dumps([*ro, str(tools)]), json.dumps(rw)),
    )
    make_task(env, "t-stop", selector=exact("acct-s1-stop"), backend="local", base_sha=head)
    make_task(env, "t-next", selector=exact("acct-s1-stop"), backend="local", base_sha=head)

    runner = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))
    [attempt_id] = scheduler.dispatch_pass(env.conn, "p1", {"local": runner}, now=env.clock.now())["launched"]
    handle = runner.handle_for(attempt_id)
    workdir = os.path.join(env.data_dir, "workdirs", attempt_id)
    db_path = os.path.join(env.data_dir, "scopepilot.db")

    tracked, scope_meta = {}, {}
    try:
        worker_ns_pid = _wait_int_file(os.path.join(workdir, "worker.pid"), timeout=15)
        grandchild_ns_pid = _wait_int_file(os.path.join(workdir, "grandchild.pid"), timeout=15)
        scope_meta, tracked, _ = _verify_ns_pids_in_host_pool(
            runner, attempt_id, (worker_ns_pid, grandchild_ns_pid), handle=handle,
        )

        _, minfo = _find_sandboxed_mountinfo(list(tracked), data_dir=env.data_dir, home=str(home))
        assert minfo is not None
        _assert_d201_mountinfo(
            minfo, data_dir=env.data_dir, home=str(home), cwd=workdir,
            inbox=os.path.join(env.data_dir, "inbox", f"{attempt_id}.git"),
            ro_paths=[*ro, str(tools)], rw_paths=rw,
        )

        assert_worker_running_no_log(runner, attempt_id, db_path=db_path)

        orig_release = scheduler.release_slots
        boundary_obs = []

        def guarded_release(conn, aid):
            if aid == attempt_id:
                obs = _observe_scope(scope_meta["unit"], scope_meta["cgroup_fs"], tracked)
                boundary_obs.append(obs)
                assert obs["all_tracked_dead"], f"process survived until release_slots: {obs}"
                assert obs["cgroup_pids"] == [], f"cgroup.procs non-empty at release_slots: {obs}"
                if scope_meta["scoped"]:
                    assert obs["cgroup_empty_or_gone"]
            return orig_release(conn, aid)

        def do_stop():
            assert cli_main(["--data-dir", env.data_dir, "attempt", "stop", "--id", attempt_id]) == 0
            capsys.readouterr()

        monkeypatch.setattr(scheduler, "release_slots", guarded_release)
        _run_stop_with_external_observer(
            do_stop, db_path=db_path, attempt_id=attempt_id, unit=scope_meta["unit"],
            cgroup_fs=scope_meta["cgroup_fs"], tracked_pids=tracked,
            require_cgroup_scope=scope_meta["scoped"],
        )
        assert len(boundary_obs) == 1
        assert free_account_slots(env, "acct-s1-stop") == 1
        assert runner.inspect(handle)["status"] in _TERMINAL_STATUSES

        [next_id] = scheduler.dispatch_pass(env.conn, "p1", {"local": runner}, now=env.clock.now())["launched"]
        assert_worker_running_no_log(runner, next_id, db_path=db_path)
        assert cli_main(["--data-dir", env.data_dir, "attempt", "stop", "--id", next_id]) == 0
        capsys.readouterr()
    finally:
        _cleanup_scope_and_pids(scope_meta.get("cgroup_fs"), tracked)


@pytest.mark.integration
@pytest.mark.skipif(_BWRAP is None or _SYSTEMD_RUN is None or _SYSTEMCTL is None,
                    reason="requires bwrap and systemd-run user scopes")
def test_ac_s1_integration_external_scope_observer_with_real_systemd_and_bwrap(tmp_path, monkeypatch):
    """AC-S1 real kernel cgroup v2 + bwrap integration: proves external scope
    discovery, D-201 mountinfo inspection, cgroup.kill, and empty/gone ordering."""
    probe = subprocess.run([_SYSTEMD_RUN, "--user", "--scope", "--quiet",
                            "--unit", f"sp-att-probe-{os.getpid()}", "--", "/bin/true"],
                           capture_output=True, text=True, timeout=10)
    if probe.returncode != 0:
        pytest.skip("systemd-run --user --scope unavailable")

    home, ro, rw = _setup_d201_home(tmp_path, monkeypatch)
    data = tmp_path / "data"
    workdir, inbox = data / "workdirs" / "att-obs", data / "inbox" / "att-obs.git"
    for d in (data / "repos", workdir, inbox):
        d.mkdir(parents=True)

    ready, script = workdir / "ready", workdir / "bg.py"
    script.write_text(f"""\
import os, subprocess, time
subprocess.Popen(["/bin/sleep", "300"])
with open({str(ready)!r}, "w") as f: f.write(str(os.getpid()))
time.sleep(300)
""")
    attempt_id = f"obs-{os.getpid()}"
    unit = f"sp-att-{attempt_id}.scope"
    bwrap_argv = LocalRunner(str(data / "local-runner.json"))._sandbox_argv(
        bwrap=_BWRAP, cwd=str(workdir), cwd_present=True, inbox=str(inbox),
        env={"HOME": str(home)}, packet_file=None, sandbox_ro=ro, sandbox_rw=rw,
    ) + [_WORKER_PYTHON, str(script)]
    proc = subprocess.Popen(
        [_SYSTEMD_RUN, "--user", "--scope", "--quiet", "--unit", unit, "--", *bwrap_argv],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    tracked, cg_fs, conn = {}, None, None
    try:
        assert _wait_for_path(str(ready), timeout=10)
        conn = connect(str(data))
        clock = FakeClock()
        migrate(conn, clock)
        scheduler.ensure_worker_slots(conn, 1)
        fenv = SimpleNamespace(conn=conn, clock=clock)
        make_account(fenv, "acct-obs", grants=[("p1", "worker", "local")])
        make_task(fenv, "t-obs", selector=exact("acct-obs"), backend="local")
        with tx(conn):
            conn.execute(
                "INSERT INTO attempts (attempt_id, project_id, task_id, task_revision,"
                " role, backend, account_id, state, external_handle, created_at, updated_at)"
                " VALUES (?, 'p1', 't-obs', 1, 'worker', 'local', 'acct-obs', 'running', ?, '0', '0')",
                (attempt_id, f"local-{attempt_id}"),
            )
            conn.execute("UPDATE account_slots SET attempt_id=? WHERE account_id='acct-obs' AND ordinal=0",
                         (attempt_id,))
            conn.execute("UPDATE worker_slots SET attempt_id=? WHERE ordinal=0", (attempt_id,))

        db_path = str(data / "scopepilot.db")
        show = _systemctl_show(unit)
        assert show.get("ActiveState") == "active", show
        _, cg_fs = _norm_cg(show["ControlGroup"])

        class ScopedRunner:
            def handle_for(self, aid): return f"local-{aid}" if aid == attempt_id else None
            def inspect(self, h): return {"status": "running" if proc.poll() is None else "exited",
                                          "pid": proc.pid, "scope_unit": unit,
                                          "cgroup_path": show["ControlGroup"]}
            def _load(self): return {"handles": {f"local-{attempt_id}": {
                "attempt_id": attempt_id, "pid": proc.pid,
                "scope_unit": unit, "cgroup_path": show["ControlGroup"]}}}

        meta, minfo, tracked = _wait_live_worker_in_scope(
            ScopedRunner(), attempt_id, db_path=db_path, data_dir=str(data), home=str(home), timeout=10)
        assert meta["scoped"] is True
        _assert_d201_mountinfo(minfo, data_dir=str(data), home=str(home),
                               cwd=str(workdir), inbox=str(inbox), ro_paths=ro, rw_paths=rw)

        def kill_then_release():
            with open(os.path.join(cg_fs, "cgroup.kill"), "w") as f:
                f.write("1\n")
            proc.wait(timeout=10)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                obs = _observe_scope(unit, cg_fs, tracked)
                if obs["cgroup_empty_or_gone"] and obs["all_tracked_dead"]:
                    break
                time.sleep(0.02)
            with tx(conn):
                scheduler.release_slots(conn, attempt_id)
                conn.execute("UPDATE attempts SET state='stopped' WHERE attempt_id=?", (attempt_id,))

        post, post_slots = _run_stop_with_external_observer(
            kill_then_release, db_path=db_path, attempt_id=attempt_id,
            unit=unit, cgroup_fs=cg_fs, tracked_pids=tracked, require_cgroup_scope=True,
        )
        assert post["cgroup_empty_or_gone"] and post["all_tracked_dead"] and post_slots["worker_slots_free"] == 1
    finally:
        if conn is not None:
            conn.close()
        _cleanup_scope_and_pids(cg_fs, tracked)
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


# ---------------------------------------------------------------------------
# D-233 Full W3 Flow Integration (non-live, real bwrap + systemd scope)
# ---------------------------------------------------------------------------

@pytest.mark.integration
@pytest.mark.skipif(_BWRAP is None or _SYSTEMD_RUN is None or _SYSTEMCTL is None,
                    reason="requires bwrap and systemd-run user scopes")
def test_ac_live_integration_w3_full_flow_candidate_submit_verify_verdict_and_scope_stop(
        tmp_path, monkeypatch, capsys):
    """AC-LIVE / D-233 / M22-F1 / M22-SUBMISSION-SCOPE non-live integration:
    runs the restored single-attempt W3 flow in real bwrap + systemd-run user
    scopes with a non-provider stay-alive double-forking local stub:
    D-201 enrollment -> live scope & mountinfo check -> inbox candidate ->
    hooksPath=/dev/null fetch -> submit (slots HELD while scope live!) ->
    SHA-bound trusted check -> PASS verdict -> attempt stop on THAT SAME
    submitted/approved attempt proving sp-att-<id>.scope empty/gone and both
    worker + double-forked SIGTERM-ignoring grandchild dead BEFORE release_slots
    while preserving receipt, SHA, verdict, fence, and approved task status ->
    idempotent repeat stop, staging promotion, and freed-slot dispatch; all
    while proving zero reads of worker logs or auth files."""
    probe = subprocess.run([_SYSTEMD_RUN, "--user", "--scope", "--quiet",
                            "--unit", f"sp-att-w3probe-{os.getpid()}", "--", "/bin/true"],
                           capture_output=True, text=True, timeout=10)
    if probe.returncode != 0:
        pytest.skip("systemd-run --user --scope unavailable")

    home, d201_ro, d201_rw = _setup_d201_home(tmp_path, monkeypatch)
    auth_file = os.path.realpath(os.path.join(d201_rw[0], "auth.json"))
    with open(auth_file, "w") as f:
        f.write('{"token": "DO_NOT_READ_AUTH"}\n')

    data = tmp_path / "data"
    real_open = _install_no_secret_read_guard(monkeypatch, [data / "logs", *d201_rw])
    capsys.readouterr()

    def cli(*args):
        rc = cli_main(["--data-dir", str(data), *args])
        captured = capsys.readouterr()
        assert rc == 0, f"{args}: rc={rc}\n{captured.err}\n{captured.out}"
        return json.loads(captured.out)

    stub_code = (
        "import json, os, signal, subprocess, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "pkt = json.loads(os.environ['SCOPEPILOT_PACKET'])\n"
        "with open('canary.py', 'w') as f: f.write('def add(a, b): return a + b\\n')\n"
        "os.makedirs('tests', exist_ok=True)\n"
        "with open('tests/test_canary.py', 'w') as f:\n"
        "    f.write('import canary\\ndef test_add(): assert canary.add(2, 3) == 5\\n')\n"
        "subprocess.run(['git', 'add', 'canary.py', 'tests/test_canary.py'], check=True)\n"
        "subprocess.run(['git', '-c', 'user.name=Canary', '-c', 'user.email=canary@example.invalid',\n"
        "                'commit', '-m', 'canary'], check=True)\n"
        "dl = time.monotonic() + 15.0\n"
        "while not os.path.exists('.proceed') and time.monotonic() < dl:\n"
        "    time.sleep(0.02)\n"
        "subprocess.run(['git', 'push', 'origin', f\"HEAD:{pkt['candidate_ref']}\"], check=True)\n"
        "p1 = os.fork()\n"
        "if p1 == 0:\n"
        "    os.setsid()\n"
        "    p2 = os.fork()\n"
        "    if p2 == 0:\n"
        "        signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "        with open('grandchild.pid', 'w') as f: f.write(str(os.getpid()))\n"
        "        time.sleep(300)\n"
        "        os._exit(0)\n"
        "    os._exit(0)\n"
        "os.waitpid(p1, 0)\n"
        "with open('worker.pid', 'w') as f: f.write(str(os.getpid()))\n"
        "time.sleep(300)\n"
    )
    stub_launcher = f"{_WORKER_PYTHON} -c {shlex.quote(stub_code)}"

    observed_scopes = []
    mapped_pre_stop = {}

    def release_stub_push(aid, workdir):
        observed_scopes.append(aid)
        with real_open(os.path.join(workdir, ".proceed"), "w") as f:
            f.write("go\n")

    def verify_double_fork_pre_stop(aid, workdir, runner, scope_meta):
        worker_ns_pid = _wait_int_file(os.path.join(workdir, "worker.pid"), timeout=15)
        grandchild_ns_pid = _wait_int_file(os.path.join(workdir, "grandchild.pid"), timeout=15)
        _, mapped, ns_map = _verify_ns_pids_in_host_pool(
            runner, aid, (worker_ns_pid, grandchild_ns_pid), scope_meta=scope_meta,
        )
        mapped_pre_stop[aid] = (mapped, ns_map)

    summary = _run_d233_w3_flow(
        data=data, seed=tmp_path / "seed", cli=cli,
        d201_ro=d201_ro, d201_rw=d201_rw, home=str(home),
        provider_account_id="stub-canary", provider_name="local",
        harness="local", provider_launcher=stub_launcher,
        selector_model="swe-2-1-high",
        is_provider_run=False, candidate_timeout=20.0, candidate_poll=0.05,
        scope_timeout=15.0, on_candidate_scope_observed=release_stub_push,
        on_pre_stop=verify_double_fork_pre_stop, monkeypatch=monkeypatch,
    )
    assert observed_scopes == [summary["attempt"]]
    assert summary["attempt"] in mapped_pre_stop
    assert summary["mountinfo_d201"] is True
    assert summary["scope_unit"] == f"sp-att-{summary['attempt']}.scope"
    assert summary["pre_stop_pids"] >= 3
    assert summary["attempt_state_after_stop"] == "submitted"
    assert summary["total_attempts"] == 1
    outcome = json.loads((data / _LIVE_OUTCOME_NAME).read_text())
    assert outcome["schema"] == _LIVE_OUTCOME_SCHEMA
    assert outcome["terminal_result"] == "passed"
    assert outcome["stage_reached"] == "stop"
    assert outcome["provider_diagnostic_available"] is True
    assert outcome["provider_exit_code_status"] in {"observed", "not-exited-or-unavailable"}
    assert outcome["quota_classifier"]["outcome"] in {
        quota.AVAILABLE, quota.QUOTA, quota.AUTH, quota.UNKNOWN}
    assert outcome["auth_classification"] in {"auth", "no-auth-evidence", "unknown"}
    assert len(outcome["stderr_tail_sanitized"]) <= 20
    assert outcome["secrecy"]["raw_worker_log_read"] is False
    assert outcome["secrecy"]["auth_files_read"] is False

    # Idempotent repeat attempt stop preserves submitted/approved artifacts.
    assert cli("attempt", "stop", "--id", summary["attempt"]) == {
        "attempt_id": summary["attempt"], "state": "stopped",
    }
    conn = connect(str(data))
    try:
        authorized = conn.execute(
            "SELECT payload FROM events WHERE kind='dispatch.authorized' AND attempt_id=?",
            (summary["attempt"],)).fetchone()
        assert json.loads(authorized[0])["model"] == "swe-2-1-high"
        assert conn.execute(
            "SELECT status FROM tasks WHERE task_id='canary-task' AND task_revision=1"
        ).fetchone()[0] == "approved"
        assert conn.execute(
            "SELECT state FROM attempts WHERE attempt_id=?", (summary["attempt"],)
        ).fetchone()[0] == "submitted"
        staged = promotion.integrate(
            conn, canon=str(data / "repos" / "canary.git"),
            workdirs_dir=str(data / "workdirs"),
            project_id="canary", task_id="canary-task", task_revision=1, now=1.0,
        )
        assert staged == summary["candidate_sha"]
    finally:
        conn.close()

    # Freed slot accepts a subsequent task cleanly via CLI.
    cli("task", "add", "--id", "canary-followup", "--project", "canary",
        "--goal-rev", "G1", "--milestone-rev", "M2", "--outcome-id", "O2",
        "--role", "worker", "--backend", "local", "--selector",
        json.dumps({"mode": "exact", "id": "stub-canary"}), "--base-sha", staged,
        "--allowed-paths", json.dumps(["canary.py"]),
        "--checks", '["pytest-canary@1"]', "--criteria", '["AC-add"]')
    cli("plan", "approve", "--project", "canary", "--milestone-rev", "M2")
    followup = cli("run", "start", "--project", "canary", "--worker-slots", "1")
    assert len(followup["launched"]) == 1, followup
    next_att = followup["launched"][0]
    try:
        assert next_att != summary["attempt"]
    finally:
        cli("attempt", "stop", "--id", next_att)


@pytest.mark.integration
@pytest.mark.skipif(_BWRAP is None or _SYSTEMD_RUN is None or _SYSTEMCTL is None,
                    reason="requires bwrap and systemd-run user scopes")
def test_ac_live_integration_w3_early_provider_exit_fails_closed(
        tmp_path, monkeypatch, capsys):
    """AC-LIVE / D-233 real bwrap + systemd-run integration: if a worker pushes
    its candidate and exits early instead of remaining alive until stopped,
    _run_d233_w3_flow runs submit -> SHA-bound check -> verdict and then fails
    explicitly as an early-exit limitation without faking a second attempt or
    reading worker logs/auth files."""
    probe = subprocess.run([_SYSTEMD_RUN, "--user", "--scope", "--quiet",
                            "--unit", f"sp-att-earlyprobe-{os.getpid()}", "--", "/bin/true"],
                           capture_output=True, text=True, timeout=10)
    if probe.returncode != 0:
        pytest.skip("systemd-run --user --scope unavailable")

    home, d201_ro, d201_rw = _setup_d201_home(tmp_path, monkeypatch)
    auth_file = os.path.realpath(os.path.join(d201_rw[0], "auth.json"))
    with open(auth_file, "w") as f:
        f.write('{"token": "DO_NOT_READ_AUTH"}\n')

    data = tmp_path / "data"
    real_open = _install_no_secret_read_guard(monkeypatch, [data / "logs", *d201_rw])
    capsys.readouterr()

    def cli(*args):
        rc = cli_main(["--data-dir", str(data), *args])
        captured = capsys.readouterr()
        assert rc == 0, f"{args}: rc={rc}\n{captured.err}\n{captured.out}"
        return json.loads(captured.out)

    early_exit_code = (
        "import json, os, subprocess, time\n"
        "pkt = json.loads(os.environ['SCOPEPILOT_PACKET'])\n"
        "with open('canary.py', 'w') as f: f.write('def add(a, b): return a + b\\n')\n"
        "os.makedirs('tests', exist_ok=True)\n"
        "with open('tests/test_canary.py', 'w') as f:\n"
        "    f.write('import canary\\ndef test_add(): assert canary.add(2, 3) == 5\\n')\n"
        "subprocess.run(['git', 'add', 'canary.py', 'tests/test_canary.py'], check=True)\n"
        "subprocess.run(['git', '-c', 'user.name=Canary', '-c', 'user.email=canary@example.invalid',\n"
        "                'commit', '-m', 'canary'], check=True)\n"
        "dl = time.monotonic() + 15.0\n"
        "while not os.path.exists('.proceed') and time.monotonic() < dl:\n"
        "    time.sleep(0.02)\n"
        "subprocess.run(['git', 'push', 'origin', f\"HEAD:{pkt['candidate_ref']}\"], check=True)\n"
    )
    stub_launcher = f"{_WORKER_PYTHON} -c {shlex.quote(early_exit_code)}"
    observed = []

    def release_push(aid, workdir):
        observed.append(aid)
        with real_open(os.path.join(workdir, ".proceed"), "w") as f:
            f.write("go\n")

    with pytest.raises(pytest.fail.Exception, match="early provider exit"):
        _run_d233_w3_flow(
            data=data, seed=tmp_path / "seed", cli=cli,
            d201_ro=d201_ro, d201_rw=d201_rw, home=str(home),
            provider_account_id="early-exit-stub", provider_name="local",
            harness="local", provider_launcher=stub_launcher,
            is_provider_run=False, candidate_timeout=20.0, candidate_poll=0.05,
            scope_timeout=15.0, on_candidate_scope_observed=release_push,
            monkeypatch=monkeypatch,
        )

    assert len(observed) == 1
    db_path = str(next(data.glob("*.db")))
    with contextlib.closing(_open_db_ro(db_path)) as db:
        total_attempts = db.execute("SELECT COUNT(*) FROM attempts WHERE project_id='canary'").fetchone()[0]
        verdicts = db.execute("SELECT verdict FROM verdicts WHERE project_id='canary'").fetchall()
    assert total_attempts == 1
    assert [v[0] for v in verdicts] == ["PASS"]
    outcome = json.loads((data / _LIVE_OUTCOME_NAME).read_text())
    assert outcome["schema"] == _LIVE_OUTCOME_SCHEMA
    assert outcome["terminal_result"] == "failed"
    assert outcome["stage_reached"] == "verdict"
    assert outcome["failure_stage"] == "stop"
    assert outcome["provider_diagnostic_available"] is True
    assert outcome["provider_exit_code"] == 0
    assert outcome["startup_classification"] == "exited-success"
    assert len(outcome["stderr_tail_sanitized"]) <= 20


# ---------------------------------------------------------------------------
# Single Live Canary (D-201 + D-233 + M22 AC-S1 + AC-LIVE) — NEVER run by workers
# ---------------------------------------------------------------------------

@pytest.mark.live
@pytest.mark.skipif(os.environ.get("SCOPEPILOT_LIVE_WORKER") != "1",
                    reason="set SCOPEPILOT_LIVE_WORKER=1 to run the real worker")
def test_ac_w3_real_local_worker_candidate_and_trusted_check(tmp_path, monkeypatch):
    """Single final-commit live canary (D-201 + D-228 + D-233 + M22-SUBMISSION-SCOPE + M22-F1):
    at most one provider launch (devin swe-2-1-high, D-201 mounts) instructed to
    push the candidate then remain alive until stopped: verifies D-201 mounts &
    transient scope while running, waits log-free for candidate, submits (slots
    held), runs SHA-bound trusted check and records PASS verdict, then calls
    attempt stop on THAT SAME live provider attempt and proves sp-att-<id>.scope
    empty/gone before slot release (or fails explicitly on early provider exit),
    without reading logs or auth files."""
    data = tmp_path / "data"
    d201_ro, d201_rw = _d201_paths()
    _install_no_secret_read_guard(monkeypatch, [data / "logs", *d201_rw])

    def cli(*args):
        proc = subprocess.run([sys.executable, "-m", "scopepilot", "--data-dir",
                               str(data), *args], text=True, capture_output=True, timeout=60)
        assert proc.returncode == 0, f"{args}: {proc.stderr}\n{proc.stdout}"
        return json.loads(proc.stdout)

    real_devin = shutil.which("devin")
    if real_devin is None:
        pytest.skip("devin CLI not found")
    provider_launcher = (
        f"{shlex.quote(real_devin)} --model swe-2-1-high --permission-mode dangerous "
        "--respect-workspace-trust false --print {packet}"
    )
    summary = _run_d233_w3_flow(
        data=data, seed=tmp_path / "seed", cli=cli,
        d201_ro=d201_ro, d201_rw=d201_rw, home=os.path.expanduser("~"),
        provider_account_id="devin-canary", provider_name="cognition",
        harness="devin",
        provider_launcher=provider_launcher,
        selector_model="swe-2-1-high",
        is_provider_run=True, candidate_timeout=1200.0, candidate_poll=5.0,
        scope_timeout=45.0,
    )
    assert summary["mountinfo_d201"] is True
    assert summary["total_attempts"] == 1
    assert summary["attempt_state_after_stop"] == "submitted"
    outcome = json.loads((data / _LIVE_OUTCOME_NAME).read_text())
    assert outcome["schema"] == _LIVE_OUTCOME_SCHEMA
    assert outcome["terminal_result"] == "passed"
    assert outcome["stage_reached"] == "stop"
    assert outcome["stages"]["stop"]["reached"] is True
    assert outcome["provider_diagnostic_schema"] == LOCAL_PROVIDER_DIAG_SCHEMA
    assert outcome["provider_exit_code_status"] in {"observed", "not-exited-or-unavailable"}
    assert outcome["quota_classifier"]["outcome"] in {
        quota.AVAILABLE, quota.QUOTA, quota.AUTH, quota.UNKNOWN}
    assert outcome["auth_classification"] in {"auth", "no-auth-evidence", "unknown"}
    assert len(outcome["stderr_tail_sanitized"]) <= 20
    assert outcome["secrecy"]["provider_output_source"] == "LocalRunner.read_provider_diagnostic"
    assert outcome["secrecy"]["raw_worker_log_read"] is False
    assert outcome["secrecy"]["auth_files_read"] is False
    print(
        f"attempt={summary['attempt']} scope_unit={summary['scope_unit']} "
        f"candidate={summary['candidate_sha']} trusted_check=passed "
        f"verdict={summary['verdict_id']} "
        f"pre_stop_pids={summary['pre_stop_pids']} "
        f"mountinfo_d201={summary['mountinfo_d201']} "
        f"attempt_state_after_stop={summary['attempt_state_after_stop']} "
        f"outcome_file={summary['outcome_file']} "
        f"same_attempt_stop_empty_before_slot_release=True slots_free=1"
    )
