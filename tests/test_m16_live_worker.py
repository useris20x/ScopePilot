"""Opt-in real local worker canary (AC-W3, D-201) and M22 AC-S1 containment tests.

Tier A invariants verified here:
- D-201 mount scope & M16-A1 qualification: host ``/`` is bound read-only (not
  absent); ``/tmp``, ``<data>/repos``, and ``$HOME`` are tmpfs-masked (with
  ``$HOME`` remounted ro); only D-201 ``sandbox_ro`` (``~/.local/bin``) is ro
  and D-201 ``sandbox_rw``, ``cwd``, and ``inbox`` are rw.
- Log secrecy & rate-limit uncertainty (M16-F3): live and AC-S1 paths never
  open/read worker logs (``<data>/logs/*.log``) or auth files.
- Single live canary + D-228 scope proof (AC-S1, AC-LIVE, M17-T2-A2): the live
  test issues ``run start`` once, waits for a running sandboxed worker in
  ``sp-att-<attempt-id>.scope``, calls ``attempt stop``, and proves via kernel
  cgroup/proc and systemd state that the scope is empty/gone and captured PIDs
  are dead before slots release.
"""
import contextlib
import json
import os
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from types import SimpleNamespace

import pytest

from scopepilot import accounts, gitops, scheduler
from scopepilot.cli import main as cli_main
from scopepilot.clock import FakeClock
from scopepilot.db import connect, migrate, tx
from scopepilot.runners import LocalRunner
from helpers import exact, free_account_slots, make_account, make_repo, make_task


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
                "worker_slots_free": free, "slots_released": (acc == 0 and wrk == 0)}
    finally:
        conn.close()


def _assert_stop_ordering(pre_obs, pre_slots, samples, post_obs, post_slots, *, require_cgroup_scope):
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
    assert post_slots["slots_released"] is True and post_slots["attempt_state"] == "stopped", post_slots


def _run_stop_with_external_observer(stop_fn, *, db_path, attempt_id, unit, cgroup_fs,
                                     tracked_pids, require_cgroup_scope, poll=0.01):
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
                          require_cgroup_scope=require_cgroup_scope)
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
                    pids = list(obs2["cgroup_pids"])
                    if isinstance(meta.get("pid"), int) and meta["pid"] > 0:
                        pids.append(meta["pid"])
                    tracked = {
                        p: st["identity"] for p in pids
                        if (st := _proc_stat(p)) and st["state"] != "Z"
                    }
                    if tracked:
                        return meta, minfo, tracked
        time.sleep(0.05)
    pytest.fail(f"worker {attempt_id} did not enter active sandboxed scope within {timeout}s "
                "(worker log not read for secrecy)")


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
    assert argv[:10] == [
        "/usr/bin/bwrap", "--ro-bind", "/", "/", "--tmpfs", "/tmp",
        "--dev", "/dev", "--proc", "/proc",
    ]
    assert ["--tmpfs", str(repos)] in pairs2
    assert ["--tmpfs", str(home)] in pairs2
    assert ["--remount-ro", str(home)] in pairs2
    assert ["--ro-bind", ro[0], ro[0]] in triples
    for rw_dir in (*rw, str(cwd), str(inbox)):
        assert ["--bind", rw_dir, rw_dir] in triples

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
def test_ac_s1_unit_liveness_and_rate_limit_never_read_logs(env, monkeypatch):
    """AC-S1 / M16-F3: live liveness and non-log rate-limit helpers never open
    <data>/logs/*.log and distinguish structured quota evidence from uncertainty."""
    log_dir = os.path.join(env.data_dir, "logs")
    os.makedirs(log_dir, exist_ok=True)
    secret_log = os.path.realpath(os.path.join(log_dir, "att-secret.log"))
    with open(secret_log, "w") as f:
        f.write("SECRET_LOG_TOKEN\nHTTP 429 Too Many Requests\n")

    import builtins
    real_open = builtins.open

    def guarded_open(file, *args, **kwargs):
        try:
            if os.path.realpath(os.fspath(file)) == secret_log:
                raise AssertionError("worker log file must never be opened")
        except TypeError:
            pass
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", guarded_open)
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
    assert "rate-limit status uncertain without logs" in str(exc.value)

    accounts.set_health(env.conn, "acct-log", "cooldown", cooldown_until=9999.0, now=1.0)
    with pytest.raises(pytest.skip.Exception, match="account-health"):
        assert_worker_running_no_log(StubRunner("exited"), "att-secret", db_path=db_path)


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

    bad = [{"ts_ns": 10, "process_or_scope_live": True, "cgroup_empty_or_gone": False, "slots_released": True}]
    with pytest.raises(AssertionError, match="slots released while scope"):
        _assert_stop_ordering(pre, pre_slots, bad, post, post_slots, require_cgroup_scope=True)

    dead_pre = {"process_or_scope_live": False, "unit_active": False, "cgroup_pids": []}
    with pytest.raises(AssertionError, match="not alive before stop"):
        _assert_stop_ordering(dead_pre, pre_slots, good, post, post_slots, require_cgroup_scope=True)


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
    handle = runner.start({
        "attempt_id": "att-d201", "task_id": "t-d201", "task_revision": 1,
        "project_id": "canary", "base_sha": "0" * 40, "allowed_paths": [],
        "cwd": str(workdir), "inbox": str(inbox),
        "sandbox_ro_paths": ro, "sandbox_rw_paths": rw,
        "launcher": f"{_WORKER_PYTHON} {probe}",
    })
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
        assert _wait_for_path(os.path.join(workdir, "worker.pid"), timeout=15)
        assert _wait_for_path(os.path.join(workdir, "grandchild.pid"), timeout=15)
        sup_pid = runner.inspect(handle)["pid"]
        with open(os.path.join(workdir, "worker.pid")) as f:
            worker_pid = int(f.read())
        with open(os.path.join(workdir, "grandchild.pid")) as f:
            grandchild_pid = int(f.read())
        for pid in (sup_pid, worker_pid, grandchild_pid, *_descendant_pids(sup_pid)):
            if (st := _proc_stat(pid)) and st["state"] != "Z":
                tracked[pid] = st["identity"]

        _, minfo = _find_sandboxed_mountinfo([worker_pid], data_dir=env.data_dir, home=str(home))
        assert minfo is not None
        _assert_d201_mountinfo(
            minfo, data_dir=env.data_dir, home=str(home), cwd=workdir,
            inbox=os.path.join(env.data_dir, "inbox", f"{attempt_id}.git"),
            ro_paths=[*ro, str(tools)], rw_paths=rw,
        )

        scope_meta = _resolve_scope(runner, attempt_id, handle=handle)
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
# Single Live Canary (D-201 + M22 AC-S1 + AC-LIVE) — NEVER run by workers
# ---------------------------------------------------------------------------

@pytest.mark.live
@pytest.mark.skipif(os.environ.get("SCOPEPILOT_LIVE_WORKER") != "1",
                    reason="set SCOPEPILOT_LIVE_WORKER=1 to run the real worker")
def test_ac_w3_real_local_worker_candidate_and_trusted_check(tmp_path):
    """Single final-commit live canary (D-201 + D-228 + M22 AC-S1):
    launches `run start` once, waits for a live D-201 sandboxed worker inside
    its transient cgroup scope, calls `attempt stop`, and proves the scope
    empty/gone and captured PIDs dead before slot release without reading logs."""
    data = tmp_path / "data"
    d201_ro, d201_rw = _d201_paths()

    def cli(*args):
        proc = subprocess.run([sys.executable, "-m", "scopepilot", "--data-dir",
                               str(data), *args], text=True, capture_output=True, timeout=60)
        assert proc.returncode == 0, f"{args}: {proc.stderr}\n{proc.stdout}"
        return json.loads(proc.stdout)

    goal = ("Add canary.py containing def add(a, b) that returns a + b, "
            "and tests/test_canary.py with pytest tests for add. "
            "Only change those two files, commit them, then push the candidate.")
    cli("project", "create", "--id", "canary", "--owner", "operator",
        "--goal-rev", "G1", "--outcome", goal)
    canon, seed = data / "repos" / "canary.git", tmp_path / "seed"
    subprocess.run(["git", "clone", str(canon), str(seed)], check=True, capture_output=True)
    subprocess.run(["git", "-c", "user.name=Canary", "-c", "user.email=canary@example.invalid",
                    "commit", "--allow-empty", "-m", "base"], cwd=seed, check=True, capture_output=True)
    base = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=seed, text=True).strip()
    subprocess.run(["git", "fetch", str(seed), "HEAD:refs/heads/staging"], cwd=canon,
                   check=True, capture_output=True)
    cli("account", "enroll", "--id", "devin-canary", "--alias", "devin-canary",
        "--provider", "cognition", "--harness", "devin", "--owner", "operator",
        "--grant", "canary:worker:local", "--launcher",
        "devin --model swe-2-1-high --permission-mode dangerous --respect-workspace-trust false --print {packet}",
        "--sandbox-ro", d201_ro[0],
        *[arg for p in d201_rw for arg in ("--sandbox-rw", p)])
    cli("account", "verify", "--id", "devin-canary", "--assurance", "operator-attested")
    cli("check", "define", "--id", "pytest-canary", "--project", "canary",
        "--argv", json.dumps(CANARY_CHECK))
    cli("task", "add", "--id", "canary-task", "--project", "canary",
        "--goal-rev", "G1", "--milestone-rev", "M1", "--outcome-id", "O1",
        "--role", "worker", "--backend", "local", "--selector",
        json.dumps({"mode": "exact", "id": "devin-canary"}), "--base-sha", base,
        "--allowed-paths", json.dumps(["canary.py", "tests/test_canary.py"]),
        "--checks", '["pytest-canary@1"]', "--criteria", '["AC-add"]')
    cli("plan", "approve", "--project", "canary", "--milestone-rev", "M1")

    db_path = str(next(data.glob("*.db")))
    runner = LocalRunner(str(data / "local-runner.json"))
    attempt = None
    scope_meta, tracked = {}, {}
    try:
        launch = cli("run", "start", "--project", "canary", "--worker-slots", "1")
        assert len(launch["launched"]) == 1, launch
        attempt = launch["launched"][0]

        home = os.path.expanduser("~")
        scope_meta, minfo, tracked = _wait_live_worker_in_scope(
            runner, attempt, db_path=db_path, data_dir=str(data), home=home, timeout=45)
        _assert_d201_mountinfo(
            minfo, data_dir=str(data), home=home,
            cwd=str(data / "workdirs" / attempt),
            inbox=str(data / "inbox" / f"{attempt}.git"),
            ro_paths=d201_ro, rw_paths=d201_rw,
        )
        with contextlib.closing(_open_db_ro(db_path)) as db:
            acc = db.execute(
                "SELECT sandbox_ro_paths, sandbox_rw_paths FROM accounts WHERE account_id='devin-canary'"
            ).fetchone()
        assert json.loads(acc[0]) == d201_ro and json.loads(acc[1]) == d201_rw

        assert_worker_running_no_log(runner, attempt, db_path=db_path,
                                     context="immediately before attempt stop")
        post_obs, post_slots = _run_stop_with_external_observer(
            lambda: cli("attempt", "stop", "--id", attempt),
            db_path=db_path, attempt_id=attempt,
            unit=scope_meta["unit"], cgroup_fs=scope_meta["cgroup_fs"],
            tracked_pids=tracked, require_cgroup_scope=True,
        )
        assert runner.inspect(runner.handle_for(attempt))["status"] in _TERMINAL_STATUSES
        assert post_obs["cgroup_empty_or_gone"] and post_obs["all_tracked_dead"]
        assert post_slots["worker_slots_free"] == 1
        print(f"attempt={attempt} scope_unit={scope_meta['unit']} pre_stop_pids={len(tracked)} "
              f"mountinfo_d201=True scope_empty_before_slot_release=True slots_free=1")
    finally:
        if attempt is not None:
            try:
                if not _read_slots_ro(db_path, attempt)["slots_released"]:
                    cli("attempt", "stop", "--id", attempt)
            except Exception:
                pass
        _cleanup_scope_and_pids(scope_meta.get("cgroup_fs"), tracked)
