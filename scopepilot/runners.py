import contextlib
import fcntl
import glob
import hashlib
import json
import os
import re
import select
import shlex
import shutil
import secrets
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Protocol

from . import outputs, quota, sandbox
from .db import record_event

OUTCOMES = ("completed", "needs_decision", "retryable_failure",
            "permanent_failure", "unknown")



def _output_log_stats(log_path, err_path):
    """Total bytes and newest mtime of sanitized runner output files.

    Returns log_bytes=None if either expected file is missing, unset,
    not a regular file, or unstatable so partial sums are never treated
    as complete; existing zero-byte files sum to a known 0.
    """
    total = 0
    newest = None
    unavailable = False
    for path in (log_path, err_path):
        if not path:
            unavailable = True
            continue
        try:
            st = os.stat(path)
        except OSError:
            unavailable = True
            continue
        if not stat.S_ISREG(st.st_mode):
            unavailable = True
            continue
        total += st.st_size
        newest = st.st_mtime if newest is None else max(newest, st.st_mtime)
    return {
        "log_bytes": None if unavailable else total,
        "last_output_at": newest,
    }


def _stats_unknown_reasons(stats):
    reasons = {}
    if stats.get("log_bytes") is None:
        reasons["log_bytes"] = "log_unavailable"
    if stats.get("last_output_at") is None:
        reasons["last_output_at"] = "log_unavailable"
    return reasons


_OUTPUT_TAIL_BYTES = 64 * 1024


def _output_log_tails(output_path, log_path):
    """Read bounded tails from the already-sanitized durable runner files.

    Preserves three states per file: None when the path is unset, missing,
    or unreadable; "" when the file exists and is zero bytes; and decoded
    tail text (<= 64 KiB) when nonempty.
    """
    def tail(path):
        if not path:
            return None
        try:
            with open(path, "rb") as f:
                f.seek(0, os.SEEK_END)
                start = max(0, f.tell() - _OUTPUT_TAIL_BYTES)
                f.seek(start)
                data = f.read(_OUTPUT_TAIL_BYTES)
        except OSError:
            return None
        if start > 0:
            i = 0
            while i < 3 and i < len(data) and (data[i] & 0xC0) == 0x80:
                i += 1
            data = data[i:]
        return data.decode("utf-8", errors="replace")

    return {"output": tail(output_path), "log": tail(log_path)}


def _fsync_dir(path):
    """fsync a directory so a just-created/removed entry in it is
    durable across a crash (AC-S3). Fails CLOSED: an open/fsync error
    propagates — a caller told its record is durable when the directory
    was never synced would make spawn/handle decisions on false
    evidence (a silently undurable 'durable' intent is worse than a
    failed write)."""
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _makedirs_durable(path):
    """os.makedirs whose RESULT is durable: fsync every parent that
    gained a new entry, so a freshly created directory chain itself
    survives a crash — an fsynced file inside a non-durable directory
    can still vanish with it (AC-S3 directory-creation durability)."""
    path = os.path.abspath(path)
    missing, d = [], path
    while not os.path.isdir(d):
        missing.append(d)
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent
    os.makedirs(path, exist_ok=True)
    for created in missing:
        _fsync_dir(os.path.dirname(created))


def _write_durable(path, text):
    """Write `text` to `path` atomically AND fsynced (tmp file in the
    target dir, fsync, rename, fsync dir): the record survives a
    coordinator crash — the durability class AC-S3 start-intents and
    durable handles need. Files are private (0600 via mkstemp)."""
    d = os.path.dirname(path) or "."
    _makedirs_durable(d)
    fd, tmp = tempfile.mkstemp(
        dir=d, prefix=os.path.basename(path) + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        _fsync_dir(d)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class IntentStore:
    """AC-S3 durable start-intents: one fsynced marker file per
    attempt_id, written BEFORE any possible spawn and removed only once
    the durable handle exists or non-spawn is proven. A marker that
    survives without a handle is the residue of a coordinator killed
    mid-start — probe() must read it as 'unknown', never 'never'."""

    def __init__(self, dir_path):
        self.dir = dir_path

    def _path(self, attempt_id):
        return os.path.join(self.dir, f"{attempt_id}.json")

    def exists(self, attempt_id):
        return os.path.exists(self._path(attempt_id))

    def read(self, attempt_id):
        path = self._path(attempt_id)
        try:
            with open(path) as f:
                data = json.load(f)
        except FileNotFoundError:
            return None
        if not isinstance(data, dict):
            raise ValueError(f"intent record is not an object: {path}")
        return data

    def write(self, attempt_id, kind, extra=None):
        rec = {"attempt_id": attempt_id, "kind": kind}
        if extra:
            rec.update(extra)
        _write_durable(self._path(attempt_id), json.dumps(rec))

    def update(self, attempt_id, kind, extra=None):
        """Rewrite an intent that already exists WITHOUT a new fsync:
        the directory entry is already durable, so existence (the only
        thing probe() reads) survives a crash regardless; the refreshed
        content — e.g. the spawned pid — is enrichment for follow-up
        tooling, and a torn update still leaves a valid 'unknown'
        residue. This keeps the post-spawn critical path short."""
        rec = {"attempt_id": attempt_id, "kind": kind}
        if extra:
            rec.update(extra)
        try:
            # r+ never creates: a file that is missing or unwritable
            # falls back to the durable write path instead of leaving
            # an unf synced new entry that a crash could silently lose
            with open(self._path(attempt_id), "r+") as f:
                f.seek(0)
                f.write(json.dumps(rec))
                f.truncate()
        except OSError:
            self.write(attempt_id, kind, extra=extra)

    def clear(self, attempt_id):
        # removal is not itself fsynced and never raises: a surviving
        # intent is always safe — either the durable handle outranks it
        # in probe(), or the residue degrades to 'unknown' and the
        # reservation is held
        try:
            os.unlink(self._path(attempt_id))
        except OSError:
            pass


def _probe_with_intents(runner, attempt_id):
    """AC-S3 safe probe snapshot for runners whose durable evidence is
    (handle rows in the state file, IntentStore markers). 'never' is
    answered only for a STABLE empty sample: the intent is read on
    both sides of the handle read, and the pair is re-sampled once
    when the two intent reads disagree — a concurrent start that
    published its durable handle and discharged a pre-existing intent
    between the samples must not produce a false 'never' (which would
    free the reservation under a possibly-live child). The remaining
    bounded hole — a start that begins AND fully completes inside the
    probe window — is closed by the caller's D-146 corroboration
    (durable launch intent + start-activity fence), not by the
    runner."""
    launched = False
    intent1 = intent2 = False
    for _ in range(2):
        intent1 = runner._intents.exists(attempt_id)
        launched = any(h.get("attempt_id") == attempt_id
                       for h in runner._load()["handles"].values())
        intent2 = runner._intents.exists(attempt_id)
        if launched or intent1 == intent2:
            break
    if launched:
        return "launched"
    if intent1 or intent2:
        # residue at either edge — a surviving intent, a start that
        # began mid-probe, or a discharge whose handle we still have
        # not seen: ambiguous, never 'never'
        return "unknown"
    return "never" if os.path.exists(runner.state_path) else "unknown"


class _ProcTable(dict):
    """A /proc snapshot plus completeness evidence. A numeric entry that
    cannot be read makes the scan incomplete: absence from the visible
    rows is not proof that no worker process is hidden."""

    def __init__(self, rows=(), errors=()):
        super().__init__(rows)
        self.errors = list(errors)
        self.incomplete = bool(errors)


class _TreeEvidence(dict):
    """Process-tree evidence plus conservative ambiguity markers."""

    def __init__(self, rows=(), *, incomplete=False, ambiguous=False,
                 reasons=(), root_pid=None):
        super().__init__(rows)
        self.incomplete = incomplete
        self.ambiguous = ambiguous
        self.reasons = list(reasons)
        self.root_pid = root_pid


def _read_process_info(pid):
    """One consistent /proc stat sample for pid, with boot-bound identity."""
    try:
        with open("/proc/sys/kernel/random/boot_id") as f:
            boot = f.read().strip()
    except OSError as e:
        raise RuntimeError("process identity unreadable: boot id") from e
    with open(f"/proc/{pid}/stat") as f:
        parts = f.read().rsplit(")", 1)[1].split()
    return {
        "ppid": int(parts[1]), "pgid": int(parts[2]),
        "sid": int(parts[3]), "state": parts[0],
        "identity": (boot, parts[19])}


def _pid_state(pid):
    """Tri-state process liveness: 'alive', confirmed-absent 'gone', or
    'unknown'. EPERM/unreadable evidence is never confused with ESRCH."""
    if not isinstance(pid, int) or pid <= 0:
        return "unknown"
    try:
        info = _read_process_info(pid)
    except FileNotFoundError:
        info = None
    except (OSError, IndexError, ValueError, TypeError, RuntimeError):
        info = None
    else:
        return "gone" if info["state"] == "Z" else "alive"
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return "gone"
    except (PermissionError, OverflowError, TypeError, OSError):
        return "unknown"
    # kill(pid, 0) proves existence, but without a readable state the
    # process may be a zombie or may have raced the stat read.
    return "unknown"


def _pid_alive(pid) -> bool:
    """True only for confirmed non-zombie liveness. Legacy callers use a
    bool; security decisions use _pid_state() so unreadable evidence stays
    distinct from confirmed absence."""
    return _pid_state(pid) == "alive"


def _proc_identity(pid):
    """(boot_id, starttime) of a readable process — the identity recorded
    at launch so a reconstructed runner can prove a pid is still the child
    it spawned before signalling it (PID-reuse guard)."""
    try:
        return _read_process_info(pid)["identity"]
    except (OSError, IndexError, ValueError, TypeError, RuntimeError):
        return None


def _owned_pid(pid, identity):
    """PID-reuse guard (policy: signal only on matching boot ID and
    start time). 'ours' — live process matches the recorded identity;
    'gone' — pid is confirmed absent or held by a different process (the
    child is provably dead either way); 'unverifiable' — identity or proc
    evidence is missing/unreadable, so the pid must never be signalled."""
    state = _pid_state(pid)
    if state == "gone":
        return "gone"
    if state != "alive" or not identity:
        return "unverifiable"
    try:
        expected = tuple(identity)
    except TypeError:
        return "unverifiable"
    live = _proc_identity(pid)
    if live is None:
        return "unverifiable"
    return "ours" if live == expected else "gone"


def _read_proc_table():
    """Snapshot /proc as pid -> parent/group/session/boot-time identity.
    Total scan failure raises; individual unreadable numeric entries make
    the returned table incomplete instead of silently looking empty."""
    try:
        with open("/proc/sys/kernel/random/boot_id") as f:
            boot = f.read().strip()
    except OSError as e:
        raise RuntimeError("process evidence unreadable: boot id") from e
    try:
        names = os.listdir("/proc")
    except OSError as e:
        raise RuntimeError("process evidence unreadable: /proc listing") from e
    table = {}
    errors = []
    for name in names:
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat") as f:
                parts = f.read().rsplit(")", 1)[1].split()
            table[int(name)] = {
                "ppid": int(parts[1]), "pgid": int(parts[2]),
                "sid": int(parts[3]), "state": parts[0],
                "identity": (boot, parts[19])}
        except (FileNotFoundError, ProcessLookupError):
            continue                    # exited during the scan (ENOENT/ESRCH)
        except (OSError, IndexError, ValueError) as e:
            errors.append(f"pid {name}: {e}")
    return _ProcTable(table, errors=errors)


def _process_tree_closure(seed, table):
    """Close trusted seed pids over descendants and their process
    groups/sessions. The seeds must already be trustworthy for THIS table
    (for example an identity-verified live root); group/session numbers
    alone are never lineage evidence for a stale seed."""
    selected = {pid for pid in seed if pid in table}
    changed = True
    while changed:
        changed = False
        groups = {table[pid]["pgid"] for pid in selected}
        sessions = {table[pid]["sid"] for pid in selected}
        for pid, info in table.items():
            if pid in selected:
                continue
            if (info["ppid"] in selected
                    or info["pgid"] in groups
                    or info["sid"] in sessions):
                selected.add(pid)
                changed = True
    return {pid: dict(table[pid]) for pid in selected}


def _snapshot_process_tree(root_pid, root_identity, table=None):
    """Whole observable tree rooted at a live identity-verified process,
    or None when the root cannot be verified (ambiguous evidence)."""
    if table is None:
        table = _read_proc_table()
    root = table.get(root_pid)
    if (root is None or root.get("state") == "Z" or not root_identity
            or root["identity"] != tuple(root_identity)):
        return None
    members = _process_tree_closure({root_pid}, table)
    return _TreeEvidence(
        members, incomplete=getattr(table, "incomplete", False),
        reasons=getattr(table, "errors", ()), root_pid=root_pid)


def _expand_process_tree(members, table=None):
    """Refresh recorded tree evidence without adopting reused pids.

    Only a pid whose current boot-id/start-time still matches its recorded
    identity is a trusted anchor. Current descendants and current members
    of that live anchor's groups/sessions are added. A numerically reused
    pid keeps the OLD recorded identity in the evidence, is never used as
    an anchor, and therefore can never make its unrelated group or session
    signalable. If such a reused pid is nevertheless reached through
    trusted lineage, the evidence is ambiguous rather than authoritative.
    """
    if table is None:
        table = _read_proc_table()
    reasons = list(getattr(members, "reasons", ()))
    reasons.extend(getattr(table, "errors", ()))
    out = _TreeEvidence(
        incomplete=(getattr(members, "incomplete", False)
                    or getattr(table, "incomplete", False)),
        ambiguous=getattr(members, "ambiguous", False),
        reasons=reasons, root_pid=getattr(members, "root_pid", None))
    out.proof_validator = getattr(members, "proof_validator", None)
    anchors = []
    for pid, info in members.items():
        recorded = dict(info)
        current = table.get(pid)
        try:
            recorded_identity = tuple(recorded.get("identity") or ())
        except TypeError:
            recorded_identity = ()
        if (current is not None and recorded_identity
                and current["identity"] == recorded_identity):
            recorded.update({
                "ppid": current["ppid"], "pgid": current["pgid"],
                "sid": current["sid"], "state": current.get("state"),
                "identity": current["identity"]})
            if current.get("state") != "Z":
                anchors.append(pid)
        out[pid] = recorded

    if anchors:
        discovered = _process_tree_closure(anchors, table)
        for pid, info in discovered.items():
            if pid not in out:
                out[pid] = dict(info)
                continue
            try:
                recorded_identity = tuple(out[pid].get("identity") or ())
            except TypeError:
                recorded_identity = ()
            if recorded_identity == tuple(info["identity"]):
                out[pid].update(info)
            else:
                # The numeric pid was reused and the replacement is reachable
                # from the tree. It may be a legitimate new descendant or an
                # unrelated process; either way the old evidence can no
                # longer prove the whole tree by itself.
                out.ambiguous = True
                out.reasons.append(f"pid {pid}: reused inside tree lineage")
    return out


def _with_tree_root(members, root_pid):
    """Attach containment-root metadata without rejecting legacy/test doubles
    that are plain dicts rather than _TreeEvidence."""
    if isinstance(members, _TreeEvidence):
        members.root_pid = root_pid
        return members
    return _TreeEvidence(members, root_pid=root_pid)


def _tree_evidence_state(members):
    """'live', 'dead' or 'unknown' for recorded whole-tree evidence.
    In particular, no live member is NOT death proof while any member or
    the proc scan itself is unverifiable/incomplete/ambiguous."""
    if not members:
        return "unknown"
    verdicts = []
    for pid, info in members.items():
        try:
            verdicts.append(_owned_pid(pid, info.get("identity")))
        except Exception:
            verdicts.append("unverifiable")
    if "ours" in verdicts:
        return "live"
    if ("unverifiable" in verdicts
            or getattr(members, "incomplete", False)
            or getattr(members, "ambiguous", False)):
        return "unknown"
    return "dead"


def _tree_has_live_member(members):
    return _tree_evidence_state(members) == "live"


def _validate_tree_pgids(members):
    own = os.getpgrp()
    bad = sorted({info["pgid"] for info in members.values()
                  if info["pgid"] <= 1 or info["pgid"] == own})
    if bad:
        raise RuntimeError(
            f"refusing to signal unsafe process group(s): {bad}")


def _current_group_member(pid, identity, pgid):
    """Immediate pre-killpg proof that THIS identity still belongs to THIS
    pgid. A stale snapshot pgid is never enough, and unsafe groups are
    refused even if a matching member appears to exist."""
    if pgid <= 1 or pgid == os.getpgrp():
        return False
    try:
        expected = tuple(identity)
    except TypeError:
        return False
    try:
        current = _read_process_info(pid)
    except (OSError, IndexError, ValueError, TypeError, RuntimeError):
        return False
    return (current["state"] != "Z" and current["identity"] == expected
            and current["pgid"] == pgid)


def _signal_process_tree(members, sig, *, protect_pids=(),
                         protected_pgids=()):
    """Signal every verified tree process group, then each verified member.
    Immediately before every killpg, an identity-matching live member must
    still belong to that same PGID. Numerically reused pids and stale or
    recycled group/session numbers are never signal authority. Protected
    pids/pgids are containment anchors (notably the supervisor) and are
    never signalled here; members in a protected group are still signalled
    individually after their own PID-reuse check."""
    _validate_tree_pgids(members)
    protect_pids = set(protect_pids)
    protected_pgids = set(protected_pgids)
    errors = []
    by_group = {}
    for pid, info in members.items():
        if pid in protect_pids:
            continue
        by_group.setdefault(info["pgid"], []).append((pid, info))
    for pgid, group_members in sorted(by_group.items()):
        if pgid in protected_pgids:
            continue
        if not any(_current_group_member(pid, info.get("identity"), pgid)
                   for pid, info in group_members):
            continue
        try:
            os.killpg(pgid, sig)
        except ProcessLookupError:
            pass
        except (PermissionError, OSError) as e:
            errors.append(f"pgid {pgid}: {e}")
    for pid, info in members.items():
        if pid in protect_pids:
            continue
        if _owned_pid(pid, info.get("identity")) != "ours":
            continue
        try:
            os.kill(pid, sig)
        except ProcessLookupError:
            pass
        except (PermissionError, OSError) as e:
            errors.append(f"pid {pid}: {e}")
    if errors:
        raise RuntimeError("process tree signal failed: "
                           + "; ".join(errors))


def _signal_identity_pid(pid, identity, sig):
    """Signal one identity-verified process, never init or this coordinator.
    This is used for the containment root only after descendant exit has
    already been proven while that root was still alive."""
    if not isinstance(pid, int) or pid <= 1 or pid == os.getpid():
        raise RuntimeError(f"refusing to signal unsafe process id: {pid}")
    if _owned_pid(pid, identity) != "ours":
        return
    try:
        os.kill(pid, sig)
    except ProcessLookupError:
        pass


def _handle_alive(procs, handle, h):
    """Whether a handle's process is still alive, using in-process Popen
    when available or the persisted (boot_id, starttime) guard."""
    proc = procs.get(handle)
    if proc is not None and hasattr(proc, "poll"):
        return proc.poll() is None
    verdict = _owned_pid(h.get("pid"), h.get("proc_identity"))
    if verdict == "ours":
        return True
    if verdict == "gone":
        return False
    return _pid_alive(h.get("pid"))


def _terminate_owned_pid(pid, identity, term_grace, *, kill_pgid=False) -> bool:
    """SIGTERM -> grace -> SIGKILL -> verify. Signals only while the
    live pid still matches the recorded (boot_id, starttime); a pid
    that cannot be proven ours is never signalled. Returns True iff
    the original child is dead."""
    for sig in (signal.SIGTERM, signal.SIGKILL):
        verdict = _owned_pid(pid, identity)
        if verdict == "gone":
            return True
        if verdict != "ours":
            return False
        if sig == signal.SIGKILL and kill_pgid:
            try:
                if os.getpgid(pid) == pid:
                    os.killpg(pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                pass
        try:
            os.kill(pid, sig)
        except (ProcessLookupError, PermissionError):
            pass
        deadline = time.monotonic() + term_grace
        while time.monotonic() < deadline:
            verdict = _owned_pid(pid, identity)
            if verdict != "ours":
                return verdict == "gone"
            time.sleep(0.05)
    return _owned_pid(pid, identity) == "gone"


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
        self._intents = IntentStore(state_path + ".intents")
        self._fail_next_start = False

    # -- test controls -----------------------------------------------------
    def fail_next_start(self):
        self._fail_next_start = True

    # -- runner contract ---------------------------------------------------
    def start(self, packet: dict) -> str:
        attempt_id = packet["attempt_id"]
        # AC-S3: durable intent BEFORE any spawn — a crash between this
        # write and the durable handle leaves residue probe() must read
        # as 'unknown', never 'never'
        self._intents.write(attempt_id, "fake")
        if self._fail_next_start:
            self._fail_next_start = False
            self._intents.clear(attempt_id)     # non-spawn proven
            raise RuntimeError("fake runner: injected start failure")
        handle = f"fake-{attempt_id}"
        state = self._load()
        state["handles"][handle] = {
            "attempt_id": attempt_id, "status": "running",
            "scope_unit": f"sp-att-{attempt_id}.scope",
            "packet_digest": packet.get("packet_digest"),
        }
        self._save(state)
        self._intents.clear(attempt_id)         # durable handle exists
        return handle

    def inspect(self, handle: str) -> dict:
        return self._load()["handles"].get(handle, {"status": "gone"})

    def observe_scope_state(self, record: dict):
        """Simulate scope observation from coordinator-owned double state."""
        if not isinstance(record, dict):
            return "ambiguous", {"reason": "malformed simulated scope record"}
        attempt = record.get("attempt_id")
        if (not isinstance(attempt, str) or not attempt
                or record.get("scope_unit") != f"sp-att-{attempt}.scope"):
            return "ambiguous", {"reason": "unbound simulated scope"}
        status = record.get("status")
        if status == "running":
            return "live", {}
        if status in ("finished", "cancelled", "exited", "failed", "stopped"):
            return "gone", {}
        return "ambiguous", {"reason": "unknown simulated scope status"}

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
        """Reconciliation evidence: 'launched', 'never' or 'unknown'.
        The durable handle outranks even a stale surviving intent; an
        intent without a handle is 'unknown' — never 'never' (AC-S3)."""
        return _probe_with_intents(self, attempt_id)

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
        # fsynced file+dir so the handle is durable before the matching
        # start-intent may be discharged (AC-S3 ordering); a durability
        # failure propagates — fail closed, never claim a handle that
        # a crash could silently drop
        d = os.path.dirname(self.state_path) or "."
        _makedirs_durable(d)
        fd, tmp = tempfile.mkstemp(
            dir=d,
            prefix=os.path.basename(self.state_path) + ".",
            suffix=".tmp")
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(state, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.state_path)
            _fsync_dir(d)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise


# LocalRunner provider-diagnostic capture contract. The trusted supervisor
# writes this file outside the worker-writable inbox/worktree; readers still
# re-bind and re-sanitize it because diagnostics are evidence, not authority.
LOCAL_PROVIDER_DIAG_SCHEMA = "scopepilot.local-provider-diagnostic/v1"
LOCAL_PROVIDER_DIAG_MAX_BYTES = 64 * 1024
LOCAL_PROVIDER_DIAG_TAIL_LINES = 20
LOCAL_PROVIDER_DIAG_LINE_CHARS = 2000

_LOCAL_DIAG_STATES = frozenset({
    "supervisor-started", "launch-authorized", "cancelled-before-launch",
    "spawn-failed", "supervisor-error", "running", "worker-exited",
    "exited",
})
_LOCAL_DIAG_STARTUPS = frozenset({
    "not-launched", "cancelled-before-launch", "starting", "spawn-failed",
    "started", "exited-success", "exited-error", "exited-signal", "unknown",
})
_LOCAL_DIAG_OUTCOMES = frozenset({"available", "quota", "auth", "unknown"})
_LOCAL_DIAG_AUTH = frozenset({"auth", "no-auth-evidence", "unknown"})

# Capture-time classifier regexes for bounded provider stderr diagnostics.
# Kept separate from _CLASS_SUBS so broadening classifier recognition never
# weakens stderr/event redaction or treats auth errors as rate limits (AC-F3).
_LOCAL_CAPTURE_QUOTA_PATTERNS = tuple(dict.fromkeys((
    *quota._QUOTA_PATTERNS,
    r"rate[-_ \t]*limit",
    r"\b429\b",
    r"quota[-_ \t]*exceeded",
    r"quota\s+exceeded",
    r"exceeded[-_ \t]+quota",
    r"quota[^\n]{0,80}(?:exceeded|exhausted|limit|reached|blocked)",
    r"too[-_ \t]+many[-_ \t]+requests",
    r"too\s+many\s+requests",
)))
_LOCAL_CAPTURE_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_LOCAL_CAPTURE_QUOTA_RES = tuple(
    re.compile(p, re.I) for p in _LOCAL_CAPTURE_QUOTA_PATTERNS
)
_LOCAL_CAPTURE_AUTH_RES = tuple(
    re.compile(p, re.I) for p in quota._AUTH_PATTERNS
)

# Closed stderr-diagnostic vocabulary (M27-DIAG / D-304). The embedded local
# supervisor runs isolated (-I -S -c) and cannot import this module, so these
# shared tables are also rendered into _LOCAL_SUPERVISOR_SCRIPT below.
_STDERR_DIAG_VOCABULARY = tuple(sorted((
    "error", "fatal", "failed", "refusing", "cannot", "could", "not",
    "no", "such", "file", "directory", "read-only", "system",
    "permission", "denied", "untrusted", "workspace", "trust", "lock",
    "session", "model", "unknown", "invalid", "unsupported", "timeout",
    "network", "connection", "refused", "exited", "panic", "errno",
    "open", "eacces", "enoent", "eperm", "erofs", "enospc",
)))
_STDERR_DIAG_PATH_BASENAMES = tuple(sorted((
    "session.lock", "config.json", "settings.json", "auth.lock",
    "resolv.conf",
)))
_STDERR_DIAG_HOME_ROOTS = (
    ("/.config/devin", "devin-config"),
    ("/.local/share/devin", "devin-data"),
    ("/.cache/devin", "devin-cache"),
    ("/.devin", "devin-home"),
)
_STDERR_DIAG_ROOT_LABELS = tuple(sorted(
    [label for _, label in _STDERR_DIAG_HOME_ROOTS]
    + ["tmp", "home", "other"]))
_STDERR_DIAG_PUNCTUATION = "\"'`.,;:()[]{}<>"
_STDERR_DIAG_LABEL_PATTERN = r"<path:([a-z0-9-]+)(?:/([^/<>]+))?>\Z"
_STDERR_DIAG_LABEL_RE = re.compile(_STDERR_DIAG_LABEL_PATTERN)


def _closed_stderr_ascii_lower(text):
    """Lowercase ASCII letters only so string offsets stay identical."""
    return "".join(
        chr(ord(ch) + 32) if "A" <= ch <= "Z" else ch for ch in text)


def _closed_stderr_path_label(path, home):
    """Map an input path to a closed <path:ROOT[/BASENAME]> label using child HOME."""
    home_clean = home if isinstance(home, str) else ""
    while home_clean.startswith("//"):
        home_clean = home_clean[1:]
    home_norm = os.path.normpath(home_clean) if home_clean else ""
    if not home_norm.startswith(os.sep):
        home_norm = ""
    expanded = path
    if path == "~" or path.startswith("~/"):
        if home_norm:
            if path == "~":
                expanded = home_norm
            else:
                expanded = (
                    ("" if home_norm == os.sep else home_norm)
                    + os.sep + path[2:]
                )
    while expanded.startswith("//"):
        expanded = expanded[1:]
    normalized = os.path.normpath(expanded)

    roots = []
    if home_norm:
        for suffix, label in _STDERR_DIAG_HOME_ROOTS:
            roots.append((
                os.path.normpath(os.path.join(home_norm, suffix.lstrip("/"))),
                label, 0))
        roots.append((home_norm, "home", 2))
    roots.append(("/tmp", "tmp", 1))
    # Match longest prefix first so child HOME under /tmp still classifies as home;
    # when child HOME is literally /tmp, prefer the fixed tmp root (tie 1 < 2).
    roots.sort(key=lambda item: (-len(item[0]), item[2]))

    root_label = "other"
    for root, label, _ in roots:
        prefix = root if root == os.sep else root + os.sep
        if normalized == root or normalized.startswith(prefix):
            root_label = label
            break

    basename = normalized.rstrip(os.sep).rsplit(os.sep, 1)[-1]
    if basename in _STDERR_DIAG_PATH_BASENAMES:
        return "<path:%s/%s>" % (root_label, basename)
    return "<path:%s>" % root_label


def _closed_stderr_classification_spans(
    low, class_subs, tokens, token_starts, token_ends, protected_tokens
):
    """Find classification phrases matching whole-token boundaries without leaking
    embedded substrings or bare numeric tokens."""
    import bisect

    spans = []
    claimed = bytearray(len(low))
    for sub in class_subs:
        if not isinstance(sub, str):
            continue
        needle = _closed_stderr_ascii_lower(sub).strip()
        # Never emit bare numeric "429" from input numbers (D-304); "http 429"
        # remains matched as a fixed multi-word classification label.
        if not needle or needle == "429":
            continue
        pos = 0
        while True:
            start = low.find(needle, pos)
            if start < 0:
                break
            end = start + len(needle)
            accepted = False
            covered = ()
            if claimed.find(1, start, end) < 0:
                first = bisect.bisect_right(token_ends, start)
                last = bisect.bisect_left(token_starts, end) - 1
                if first <= last:
                    covered = range(first, last + 1)
                    if not any(i in protected_tokens for i in covered):
                        cores = [tokens[i][3] for i in covered]
                        if needle == "temporar":
                            accepted = (
                                len(cores) == 1
                                and cores[0].isalpha()
                                and cores[0].startswith("temporar")
                            )
                        else:
                            accepted = " ".join(cores) == needle
            if accepted:
                spans.append((start, end, needle))
                claimed[start:end] = b"\x01" * (end - start)
                pos = end
            else:
                pos = start + 1
    spans.sort(key=lambda item: item[0])
    return spans


def _closed_stderr_sanitize(
    line, class_subs, *, home, line_bytes, line_truncated=False
):
    """Sanitize a stderr line to the closed vocabulary, path labels, and <redacted>."""
    import bisect

    low = _closed_stderr_ascii_lower(line)
    tokens = []
    protected_tokens = set()
    for match in re.finditer(r"\S+", line):
        raw = match.group(0)
        core = raw.strip(_STDERR_DIAG_PUNCTUATION)
        core_low = _closed_stderr_ascii_lower(core)
        index = len(tokens)
        tokens.append((match.start(), match.end(), raw, core_low, core))
        labelled = _STDERR_DIAG_LABEL_RE.fullmatch(raw)
        valid_label = bool(
            labelled
            and labelled.group(1) in _STDERR_DIAG_ROOT_LABELS
            and (labelled.group(2) is None
                 or labelled.group(2) in _STDERR_DIAG_PATH_BASENAMES)
        )
        if valid_label or core.startswith(("/", "~")):
            protected_tokens.add(index)
    # A line truncated before trailing whitespace may cut a token mid-lexeme
    # (e.g. '4299' -> '429', 'errorXYZ' -> 'error', '/tmp2' -> '/tmp'); never
    # classify or match a boundary-cut trailing token.
    truncated_token = (
        len(tokens) - 1
        if line_truncated and tokens and tokens[-1][1] == len(line)
        else None
    )
    if truncated_token is not None:
        protected_tokens.add(truncated_token)
    token_starts = [token[0] for token in tokens]
    token_ends = [token[1] for token in tokens]

    classified_tokens = set()
    seen_phrases = set()
    for start, end, phrase in _closed_stderr_classification_spans(
            low, class_subs, tokens, token_starts, token_ends,
            protected_tokens):
        first = bisect.bisect_right(token_ends, start)
        last = bisect.bisect_left(token_starts, end) - 1
        if first > last:
            continue
        classified_tokens.update(range(first, last + 1))
        seen_phrases.add(phrase)

    out = []
    out_len = 0
    output_closed = False

    def add(piece):
        nonlocal out_len, output_closed
        if output_closed:
            return False
        if not piece:
            return True
        if piece == "<redacted>" and out and out[-1] == "<redacted>":
            return True
        extra = len(piece) + (1 if out else 0)
        if out_len + extra > line_bytes:
            output_closed = True
            return False
        out.append(piece)
        out_len += extra
        return True

    ordered_phrases = []
    for sub in class_subs:
        if not isinstance(sub, str):
            continue
        phrase = _closed_stderr_ascii_lower(sub).strip()
        if phrase in seen_phrases and phrase not in ordered_phrases:
            ordered_phrases.append(phrase)
    for phrase in ordered_phrases:
        add(phrase)

    index = 0
    while index < len(tokens) and not output_closed:
        if index in classified_tokens:
            index += 1
            continue
        if index == truncated_token:
            add("<redacted>")
            index += 1
            continue

        _, _, raw, core_low, core = tokens[index]
        piece = None
        labelled = _STDERR_DIAG_LABEL_RE.fullmatch(raw)
        if labelled:
            root, basename = labelled.groups()
            if root in _STDERR_DIAG_ROOT_LABELS and (
                    basename is None
                    or basename in _STDERR_DIAG_PATH_BASENAMES):
                piece = "<path:%s%s>" % (
                    root, "/" + basename if basename is not None else "")
        if piece is None:
            if not core:
                piece = "<redacted>"
            elif core.startswith(("/", "~")):
                piece = _closed_stderr_path_label(core, home)
            elif core_low in _STDERR_DIAG_VOCABULARY:
                piece = core_low
            else:
                piece = "<redacted>"
        add(piece)
        index += 1
    return " ".join(out)


def _classify_local_capture_stderr(
    text: str, *, exit_code: int | None = None, exit_observed: bool = True
) -> dict:
    """Classify bounded provider stderr under the capture-time rules.

    Mirrors `_LOCAL_SUPERVISOR_SCRIPT` quota/auth precedence without
    reading logs or exposing unredacted stderr."""
    scan = " ".join(_LOCAL_CAPTURE_ANSI_RE.sub("", text).split())
    seen_quota = any(p.search(scan) for p in _LOCAL_CAPTURE_QUOTA_RES)
    seen_auth = any(p.search(scan) for p in _LOCAL_CAPTURE_AUTH_RES)
    if seen_auth:
        outcome = "auth"
    elif seen_quota:
        outcome = "quota"
    elif exit_observed and exit_code == 0:
        outcome = "available"
    else:
        outcome = "unknown"
    if seen_auth:
        auth_class = "auth"
    elif text or exit_observed:
        auth_class = "no-auth-evidence"
    else:
        auth_class = "unknown"
    return {
        "outcome": outcome,
        "rate_limited": outcome == "quota",
        "auth_classification": auth_class,
    }


def _local_diag_unavailable(attempt_id, path, error):
    return {
        "schema": LOCAL_PROVIDER_DIAG_SCHEMA,
        "attempt_id": attempt_id,
        "available": False,
        "state": "unavailable",
        "provider_exit_code": None,
        "provider_exit_code_status": "not-exited-or-unavailable",
        "quota_classifier": {
            "classifier": "capture-time bounded provider stderr",
            "outcome": "unknown",
            "rate_limited": False,
            "input_source": "unavailable",
        },
        "auth_classification": "unknown",
        "startup_classification": "unknown",
        "stderr_tail_sanitized": [],
        "capture": {
            "max_tail_lines": LOCAL_PROVIDER_DIAG_TAIL_LINES,
            "max_line_bytes": LOCAL_PROVIDER_DIAG_LINE_CHARS,
            "stderr_truncated": False,
            "stderr_lines_seen": 0,
            "stdout_bytes": 0,
            "stderr_bytes": 0,
            "stdout_eof": False,
            "stderr_eof": False,
        },
        "secrecy": {
            "raw_stderr_persisted": False,
            "sanitizer": "closed-set stderr vocabulary v1",
        },
        "diagnostic_path": path,
        "error": error,
    }


def _normalize_local_provider_diag(diag, *, attempt_id, path, child_home=""):
    """Bound and re-sanitize a diagnostic object before coordinator use.

    The file is written by the trusted supervisor outside worker-writable
    mounts, but it is still operational input rather than termination or
    quota authority. This normalization is deliberately total: malformed or
    hostile content degrades to unknown/unavailable instead of propagating
    raw text, oversized lines or attacker-chosen classification values."""
    if not isinstance(diag, dict):
        raise ValueError("diagnostic is not an object")
    if diag.get("schema") != LOCAL_PROVIDER_DIAG_SCHEMA:
        raise ValueError("diagnostic schema mismatch")
    if diag.get("attempt_id") != attempt_id:
        raise ValueError("diagnostic attempt mismatch")

    out = _local_diag_unavailable(attempt_id, path, None)
    out.pop("error", None)
    out["available"] = True
    state = diag.get("state")
    out["state"] = state if state in _LOCAL_DIAG_STATES else "supervisor-error"

    exit_code = diag.get("provider_exit_code")
    if (isinstance(exit_code, int) and not isinstance(exit_code, bool)
            and -128 <= exit_code <= 255):
        out["provider_exit_code"] = exit_code
        out["provider_exit_code_status"] = "observed"
    else:
        out["provider_exit_code"] = None
        out["provider_exit_code_status"] = "not-exited-or-unavailable"

    qc = diag.get("quota_classifier")
    outcome = qc.get("outcome") if isinstance(qc, dict) else None
    if outcome not in _LOCAL_DIAG_OUTCOMES:
        outcome = "unknown"
    input_source = qc.get("input_source") if isinstance(qc, dict) else None
    if input_source not in ("capture-time bounded provider stderr", "unavailable"):
        input_source = "unavailable"
    if input_source != "capture-time bounded provider stderr":
        outcome = "unknown"
    out["quota_classifier"] = {
        "classifier": "capture-time bounded provider stderr",
        "outcome": outcome,
        "rate_limited": outcome == "quota",
        "input_source": input_source,
    }

    auth = diag.get("auth_classification")
    out["auth_classification"] = auth if auth in _LOCAL_DIAG_AUTH else "unknown"
    startup = diag.get("startup_classification")
    out["startup_classification"] = (
        startup if startup in _LOCAL_DIAG_STARTUPS else "unknown")

    raw_lines = diag.get("stderr_tail_sanitized")
    lines = []
    if isinstance(raw_lines, list):
        for item in raw_lines[-LOCAL_PROVIDER_DIAG_TAIL_LINES:]:
            if not isinstance(item, str):
                continue
            line_truncated = len(item) > LOCAL_PROVIDER_DIAG_LINE_CHARS
            bounded = item[:LOCAL_PROVIDER_DIAG_LINE_CHARS]
            lines.append(
                _sanitize_err_line(
                    bounded,
                    child_home=child_home,
                    line_truncated=line_truncated))
    out["stderr_tail_sanitized"] = lines

    cap = diag.get("capture") if isinstance(diag.get("capture"), dict) else {}
    def nonneg_int(name):
        value = cap.get(name)
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            return min(value, 10**15)
        return 0
    out["capture"] = {
        "max_tail_lines": LOCAL_PROVIDER_DIAG_TAIL_LINES,
        "max_line_bytes": LOCAL_PROVIDER_DIAG_LINE_CHARS,
        "stderr_truncated": cap.get("stderr_truncated") is True,
        "stderr_lines_seen": nonneg_int("stderr_lines_seen"),
        "stdout_bytes": nonneg_int("stdout_bytes"),
        "stderr_bytes": nonneg_int("stderr_bytes"),
        "stdout_eof": cap.get("stdout_eof") is True,
        "stderr_eof": cap.get("stderr_eof") is True,
    }
    return out

# LocalRunner's detached parent. bwrap keeps --die-with-parent, but the
# parent that must not die is this long-lived supervisor rather than the
# short-lived coordinator/CLI process. It owns its own session, ignores
# SIGHUP, forwards termination to the bwrap child, and exits with the
# child's status. stderr is the already-open attempt log fd. Worker stdout
# and stderr are forwarded byte-for-byte to that fd while a bounded,
# sanitized, structured diagnostic is captured in parallel.
_LOCAL_SUPERVISOR_SCRIPT_TEMPLATE = r"""
import ctypes, json, os, re, select, signal, subprocess, sys, time

def _boot_id():
    try:
        with open("/proc/sys/kernel/random/boot_id") as f:
            return f.read().strip()
    except OSError:
        return None

def _stat_info(pid):
    try:
        with open(f"/proc/{int(pid)}/stat") as f:
            parts = f.read().rsplit(")", 1)[1].split()
        return parts[0], parts[19]
    except (OSError, IndexError, ValueError):
        return None, None

def _exe_info(pid):
    try:
        return os.readlink(f"/proc/{int(pid)}/exe")
    except OSError:
        return None

def _inner_ident(pid):
    st, start = _stat_info(pid)
    exe = _exe_info(pid)
    boot = _boot_id()
    if not st or not start or not exe or not boot:
        return None
    return (boot, start, exe)

_, sup_start = _stat_info(os.getpid())
inner_pid = None
inner_ident = None
cancel_requested = False

def _capture_inner(buf):
    global inner_pid, inner_ident
    if inner_pid is not None or not buf:
        return False
    try:
        data = json.loads(buf.decode())
    except Exception:
        return False
    if not isinstance(data, dict):
        return True
    parsed = data.get("child-pid")
    if not isinstance(parsed, int) or isinstance(parsed, bool) or parsed <= 0:
        return True
    ident = _inner_ident(parsed)
    if ident is None or not sup_start:
        return True
    try:
        if int(ident[1]) < int(sup_start):
            return True
    except ValueError:
        return True
    inner_pid = parsed
    inner_ident = ident
    return True

def _drain_info(fd, buf):
    if fd is None:
        return None, buf
    while True:
        try:
            r, _, _ = select.select([fd], [], [], 0)
        except InterruptedError:
            continue
        except OSError:
            try:
                os.close(fd)
            except OSError:
                pass
            return None, buf
        if not r:
            return fd, buf
        try:
            chunk = os.read(fd, 4096)
        except InterruptedError:
            continue
        except OSError:
            try:
                os.close(fd)
            except OSError:
                pass
            return None, buf
        if not chunk:
            _capture_inner(buf)
            try:
                os.close(fd)
            except OSError:
                pass
            return None, buf
        buf += chunk
        if b"}" in buf and _capture_inner(buf):
            try:
                os.close(fd)
            except OSError:
                pass
            return None, buf

def _kill_verified_inner():
    if not inner_pid or not inner_ident:
        return
    st, start = _stat_info(inner_pid)
    exe = _exe_info(inner_pid)
    boot = _boot_id()
    if not st or st == "Z":
        return
    if (boot, start, exe) != inner_ident:
        return
    try:
        os.kill(int(inner_pid), signal.SIGKILL)
    except OSError:
        pass

def on_stop(sig, _frame):
    global cancel_requested
    cancel_requested = True

signal.signal(signal.SIGTERM, on_stop)
signal.signal(signal.SIGINT, on_stop)
signal.signal(signal.SIGHUP, signal.SIG_IGN)
os.umask(0o077)
subreaper = False
try:
    subreaper = ctypes.CDLL("libc.so.6").prctl(36, 1) == 0  # PR_SET_CHILD_SUBREAPER
except Exception:
    pass
if not subreaper:
    sys.exit(90)       # without subreaper lineage, empty-tree proof is unsafe
proof_path = sys.argv[2]
proof_fd = int(sys.argv[3])
launch_fd = int(sys.argv[4])
cancel_path = sys.argv[5]
attempt_id = sys.argv[6]
diag_path = sys.argv[7]
_raw_class_cfg = json.loads(sys.argv[8])
if isinstance(_raw_class_cfg, dict):
    class_subs = _raw_class_cfg.get("subs") or []
    child_home = _raw_class_cfg.get("child_home") or ""
else:
    class_subs = _raw_class_cfg
    child_home = ""
quota_patterns = json.loads(sys.argv[9])
auth_patterns = json.loads(sys.argv[10])
attempt_dir = sys.argv[11]
child_argv = sys.argv[12:]

DIAG_SCHEMA = "scopepilot.local-provider-diagnostic/v1"
TAIL_LINES = 20
LINE_BYTES = 2000
READ_CHUNK = 65536
CHUNKS_PER_LOOP = 4
FINAL_DRAIN_ROUNDS = 16

quota_res = [re.compile(p, re.I) for p in quota_patterns]
auth_res = [re.compile(p, re.I) for p in auth_patterns]
ansi_re = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
class_seen = {"quota": False, "auth": False}
CLASSIFIER_CAPTURE_BYTES = 65536

import bisect, os, re
_STDERR_DIAG_VOCABULARY = __SCOPEPILOT_STDERR_VOCABULARY__
_STDERR_DIAG_PATH_BASENAMES = __SCOPEPILOT_STDERR_PATH_BASENAMES__
_STDERR_DIAG_HOME_ROOTS = __SCOPEPILOT_STDERR_HOME_ROOTS__
_STDERR_DIAG_ROOT_LABELS = __SCOPEPILOT_STDERR_ROOT_LABELS__
_STDERR_DIAG_PUNCTUATION = __SCOPEPILOT_STDERR_PUNCTUATION__
_STDERR_DIAG_LABEL_PATTERN = __SCOPEPILOT_STDERR_LABEL_PATTERN__
_STDERR_DIAG_LABEL_RE = re.compile(_STDERR_DIAG_LABEL_PATTERN)

def _closed_stderr_ascii_lower(text):
    return "".join(
        chr(ord(ch) + 32) if "A" <= ch <= "Z" else ch for ch in text)

def _closed_stderr_path_label(path, home):
    home_clean = home if isinstance(home, str) else ""
    while home_clean.startswith("//"):
        home_clean = home_clean[1:]
    home_norm = os.path.normpath(home_clean) if home_clean else ""
    if not home_norm.startswith(os.sep):
        home_norm = ""
    expanded = path
    if path == "~" or path.startswith("~/"):
        if home_norm:
            if path == "~":
                expanded = home_norm
            else:
                expanded = (
                    ("" if home_norm == os.sep else home_norm)
                    + os.sep + path[2:]
                )
    while expanded.startswith("//"):
        expanded = expanded[1:]
    normalized = os.path.normpath(expanded)

    roots = []
    if home_norm:
        for suffix, label in _STDERR_DIAG_HOME_ROOTS:
            roots.append((
                os.path.normpath(os.path.join(home_norm, suffix.lstrip("/"))),
                label, 0))
        roots.append((home_norm, "home", 2))
    roots.append(("/tmp", "tmp", 1))
    roots.sort(key=lambda item: (-len(item[0]), item[2]))

    root_label = "other"
    for root, label, _ in roots:
        prefix = root if root == os.sep else root + os.sep
        if normalized == root or normalized.startswith(prefix):
            root_label = label
            break

    basename = normalized.rstrip(os.sep).rsplit(os.sep, 1)[-1]
    if basename in _STDERR_DIAG_PATH_BASENAMES:
        return "<path:%s/%s>" % (root_label, basename)
    return "<path:%s>" % root_label

def _closed_stderr_classification_spans(
    low, class_subs, tokens, token_starts, token_ends, protected_tokens
):
    import bisect

    spans = []
    claimed = bytearray(len(low))
    for sub in class_subs:
        if not isinstance(sub, str):
            continue
        needle = _closed_stderr_ascii_lower(sub).strip()
        if not needle or needle == "429":
            continue
        pos = 0
        while True:
            start = low.find(needle, pos)
            if start < 0:
                break
            end = start + len(needle)
            accepted = False
            covered = ()
            if claimed.find(1, start, end) < 0:
                first = bisect.bisect_right(token_ends, start)
                last = bisect.bisect_left(token_starts, end) - 1
                if first <= last:
                    covered = range(first, last + 1)
                    if not any(i in protected_tokens for i in covered):
                        cores = [tokens[i][3] for i in covered]
                        if needle == "temporar":
                            accepted = (
                                len(cores) == 1
                                and cores[0].isalpha()
                                and cores[0].startswith("temporar")
                            )
                        else:
                            accepted = " ".join(cores) == needle
            if accepted:
                spans.append((start, end, needle))
                claimed[start:end] = b"\x01" * (end - start)
                pos = end
            else:
                pos = start + 1
    spans.sort(key=lambda item: item[0])
    return spans

def _closed_stderr_sanitize(
    line, class_subs, *, home, line_bytes, line_truncated=False
):
    import bisect

    low = _closed_stderr_ascii_lower(line)
    tokens = []
    protected_tokens = set()
    for match in re.finditer(r"\S+", line):
        raw = match.group(0)
        core = raw.strip(_STDERR_DIAG_PUNCTUATION)
        core_low = _closed_stderr_ascii_lower(core)
        index = len(tokens)
        tokens.append((match.start(), match.end(), raw, core_low, core))
        labelled = _STDERR_DIAG_LABEL_RE.fullmatch(raw)
        valid_label = bool(
            labelled
            and labelled.group(1) in _STDERR_DIAG_ROOT_LABELS
            and (labelled.group(2) is None
                 or labelled.group(2) in _STDERR_DIAG_PATH_BASENAMES)
        )
        if valid_label or core.startswith(("/", "~")):
            protected_tokens.add(index)
    truncated_token = (
        len(tokens) - 1
        if line_truncated and tokens and tokens[-1][1] == len(line)
        else None
    )
    if truncated_token is not None:
        protected_tokens.add(truncated_token)
    token_starts = [token[0] for token in tokens]
    token_ends = [token[1] for token in tokens]

    classified_tokens = set()
    seen_phrases = set()
    for start, end, phrase in _closed_stderr_classification_spans(
            low, class_subs, tokens, token_starts, token_ends,
            protected_tokens):
        first = bisect.bisect_right(token_ends, start)
        last = bisect.bisect_left(token_starts, end) - 1
        if first > last:
            continue
        classified_tokens.update(range(first, last + 1))
        seen_phrases.add(phrase)

    out = []
    out_len = 0
    output_closed = False

    def add(piece):
        nonlocal out_len, output_closed
        if output_closed:
            return False
        if not piece:
            return True
        if piece == "<redacted>" and out and out[-1] == "<redacted>":
            return True
        extra = len(piece) + (1 if out else 0)
        if out_len + extra > line_bytes:
            output_closed = True
            return False
        out.append(piece)
        out_len += extra
        return True

    ordered_phrases = []
    for sub in class_subs:
        if not isinstance(sub, str):
            continue
        phrase = _closed_stderr_ascii_lower(sub).strip()
        if phrase in seen_phrases and phrase not in ordered_phrases:
            ordered_phrases.append(phrase)
    for phrase in ordered_phrases:
        add(phrase)

    index = 0
    while index < len(tokens) and not output_closed:
        if index in classified_tokens:
            index += 1
            continue
        if index == truncated_token:
            add("<redacted>")
            index += 1
            continue

        _, _, raw, core_low, core = tokens[index]
        piece = None
        labelled = _STDERR_DIAG_LABEL_RE.fullmatch(raw)
        if labelled:
            root, basename = labelled.groups()
            if root in _STDERR_DIAG_ROOT_LABELS and (
                    basename is None
                    or basename in _STDERR_DIAG_PATH_BASENAMES):
                piece = "<path:%s%s>" % (
                    root, "/" + basename if basename is not None else "")
        if piece is None:
            if not core:
                piece = "<redacted>"
            elif core.startswith(("/", "~")):
                piece = _closed_stderr_path_label(core, home)
            elif core_low in _STDERR_DIAG_VOCABULARY:
                piece = core_low
            else:
                piece = "<redacted>"
        add(piece)
        index += 1
    return " ".join(out)

def matched_subs(low):
    matched, rem = [], low
    for sub in class_subs:
        if sub in rem:
            matched.append(sub)
            rem = rem.replace(sub, " ")
    return matched, rem

def sanitize_err_line(line, child_home=None, *, line_truncated=False):
    effective_home = (
        globals().get("child_home", "")
        if child_home is None else child_home
    )
    return _closed_stderr_sanitize(
        line, class_subs, home=effective_home, line_bytes=LINE_BYTES,
        line_truncated=line_truncated)

class BoundedStderrCapture:
    # Keep a bounded raw classifier tail in memory and a separately bounded
    # sanitized line tail for persistence. Long diagnostic lines are capped.
    def __init__(self):
        self.current = bytearray()
        self.current_truncated = False
        self.discarding = False
        self.truncated = False
        self.lines_seen = 0
        self.raw_lines = []
        self.clean_lines = []
        self.classifier_capture = bytearray()
        self.classified = False

    def finish_line(self):
        raw = bytes(self.current).decode("utf-8", "replace")
        line_truncated = self.current_truncated
        self.raw_lines.append(raw)
        self.clean_lines.append(
            sanitize_err_line(raw, line_truncated=line_truncated))
        if len(self.raw_lines) > TAIL_LINES:
            self.raw_lines.pop(0)
        if len(self.clean_lines) > TAIL_LINES:
            self.clean_lines.pop(0)
        self.lines_seen += 1
        self.current.clear()
        self.current_truncated = False
        self.discarding = False

    def feed(self, data):
        self.classifier_capture.extend(data)
        if len(self.classifier_capture) > CLASSIFIER_CAPTURE_BYTES:
            del self.classifier_capture[:-CLASSIFIER_CAPTURE_BYTES]
        pos = 0
        size = len(data)
        while pos < size:
            if self.discarding:
                nl = data.find(b"\n", pos)
                if nl < 0:
                    return
                self.finish_line()
                pos = nl + 1
                continue
            nl = data.find(b"\n", pos)
            end = size if nl < 0 else nl
            avail = LINE_BYTES - len(self.current)
            seg_len = end - pos
            if seg_len <= avail:
                if seg_len:
                    self.current.extend(data[pos:end])
            else:
                if avail > 0:
                    self.current.extend(data[pos:pos + avail])
                self.truncated = True
                self.current_truncated = True
            if nl >= 0:
                self.finish_line()
                pos = nl + 1
            else:
                if seg_len > avail:
                    self.discarding = True
                pos = end

    def finish_eof(self):
        if not self.classified:
            scan = self.classifier_capture.decode("utf-8", "replace")
            scan = " ".join(ansi_re.sub("", scan).split())
            class_seen["auth"] = any(p.search(scan) for p in auth_res)
            class_seen["quota"] = any(p.search(scan) for p in quota_res)
            self.classifier_capture.clear()
            self.classified = True
        if self.current or self.discarding:
            self.finish_line()

stderr_capture = BoundedStderrCapture()
stream_stats = {"stdout_bytes": 0, "stderr_bytes": 0,
                "stdout_eof": False, "stderr_eof": False}
diag_state = {
    "state": "supervisor-started",
    "startup": "not-launched",
    "exit_code": None,
    "exit_observed": False,
}

def quota_outcome():
    if class_seen["auth"]:
        return "auth"
    if class_seen["quota"]:
        return "quota"
    if diag_state["exit_code"] == 0 and diag_state["exit_observed"]:
        return "available"
    return "unknown"

def auth_classification():
    if class_seen["auth"]:
        return "auth"
    if (stderr_capture.lines_seen or stderr_capture.current
            or diag_state["exit_observed"]):
        return "no-auth-evidence"
    return "unknown"

def diagnostic_object():
    outcome = quota_outcome()
    return {
        "schema": DIAG_SCHEMA,
        "attempt_id": attempt_id,
        "state": diag_state["state"],
        "provider_exit_code": (diag_state["exit_code"]
                               if diag_state["exit_observed"] else None),
        "provider_exit_code_status": ("observed" if diag_state["exit_observed"]
                                      else "not-exited-or-unavailable"),
        "quota_classifier": {
            "classifier": "capture-time bounded provider stderr",
            "outcome": outcome,
            "rate_limited": outcome == "quota",
            "input_source": ("capture-time bounded provider stderr"
                             if diag_state["state"] in
                             ("running", "worker-exited", "exited")
                             else "unavailable"),
        },
        "auth_classification": auth_classification(),
        "startup_classification": diag_state["startup"],
        "stderr_tail_sanitized": list(stderr_capture.clean_lines),
        "capture": {
            "max_tail_lines": TAIL_LINES,
            "max_line_bytes": LINE_BYTES,
            "stderr_truncated": stderr_capture.truncated,
            "stderr_lines_seen": stderr_capture.lines_seen,
            "stdout_bytes": stream_stats["stdout_bytes"],
            "stderr_bytes": stream_stats["stderr_bytes"],
            "stdout_eof": stream_stats["stdout_eof"],
            "stderr_eof": stream_stats["stderr_eof"],
        },
        "secrecy": {
            "raw_stderr_persisted": False,
            "sanitizer": "closed-set stderr vocabulary v1",
        },
        "updated_at": time.time(),
    }

def write_diag(state=None, startup=None, exit_code=None, exit_observed=None):
    if state is not None:
        diag_state["state"] = state
    if startup is not None:
        diag_state["startup"] = startup
    if exit_code is not None:
        diag_state["exit_code"] = exit_code
    if exit_observed is not None:
        diag_state["exit_observed"] = bool(exit_observed)
    tmp = diag_path + ".tmp"
    try:
        diag_dir = os.path.dirname(diag_path)
        try:
            os.makedirs(diag_dir, mode=0o700, exist_ok=True)
            os.chmod(diag_dir, 0o700)
        except OSError:
            # Diagnostics are auxiliary evidence: never let their storage
            # interfere with the worker launch, but do not write possibly
            # sensitive operational evidence into a directory whose private
            # permissions cannot be enforced. A missing file reads back as
            # unavailable/unknown, which is the fail-closed result.
            return
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            payload = json.dumps(diagnostic_object(), sort_keys=True,
                                 separators=(",", ":")).encode("utf-8")
            with os.fdopen(fd, "wb") as f:
                f.write(payload + b"\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, diag_path)
            try:
                dfd = os.open(diag_dir, os.O_RDONLY)
                try:
                    os.fsync(dfd)
                finally:
                    os.close(dfd)
            except OSError:
                pass
        except BaseException:
            try:
                os.close(fd)
            except Exception:
                pass
            raise
    except Exception:
        try:
            os.unlink(tmp)
        except Exception:
            pass

write_diag()

# The nonce reaches only this supervisor through an inherited fd. It is
# read and closed before the worker is spawned, so the worker cannot
# inherit it or learn it from the supervisor command line.
nonce_bytes = b""
while True:
    chunk = os.read(proof_fd, 128)
    if not chunk:
        break
    nonce_bytes += chunk
os.close(proof_fd)
nonce = nonce_bytes.decode()

def write_exit_proof(evidence="subreaper-wait-echild-v1"):
    # Authoritative containment proof: the supervisor is a subreaper, so
    # while it remains alive no worker descendant can be reparented outside
    # its waitable lineage. The caller invokes this only after waitpid(-1)
    # reports ECHILD (or before the first worker Popen). ECHILD is kernel
    # evidence that the supervisor has no children; because any indirect
    # descendant implies a live or zombie top-level child of this supervisor,
    # it proves the COMPLETE worker tree is gone. No /proc scan ordering or
    # duration is part of the proof.
    proof = {"pid": os.getpid(), "nonce": nonce, "complete": True,
             "members": {}, "evidence": evidence}
    tmp = proof_path + ".tmp"
    try:
        with open(tmp, "w") as f:
            json.dump(proof, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, proof_path)
    except Exception:
        try:
            os.unlink(tmp)
        except Exception:
            pass

# Coordinator-visible launch gate (M19-F4): the worker Popen is impossible
# until the coordinator has published the handle and written exactly one
# activation byte. A cancellation marker visible before activation aborts
# the launch. If activation and cancellation race after the final check,
# subreaper containment plus the ECHILD proof — never a scan that happened
# to look empty — decides whether termination is proven.
authorized = False
while True:
    if cancel_requested or os.path.exists(cancel_path):
        break
    try:
        ready, _, _ = select.select([launch_fd], [], [], 0.05)
    except InterruptedError:
        continue
    if not ready:
        continue
    try:
        decision = os.read(launch_fd, 1)
    except OSError:
        decision = b""
    authorized = (decision == b"G" and not cancel_requested
                  and not os.path.exists(cancel_path))
    break
try:
    os.close(launch_fd)
except OSError:
    pass
if not authorized:
    write_diag("cancelled-before-launch", "cancelled-before-launch")
    write_exit_proof("prelaunch-no-popen-v1")
    sys.exit(91)
# Closing the race as far as userland can: a cancellation observed after
# activation but before the exec still prevents the worker Popen. A cancel
# landing after this final check is handled only through subreaper/ECHILD
# termination proof, never through a possibly-empty scan.
if cancel_requested or os.path.exists(cancel_path):
    write_diag("cancelled-before-launch", "cancelled-before-launch")
    write_exit_proof("prelaunch-no-popen-v1")
    sys.exit(91)

write_diag("launch-authorized", "starting")
worker_env = {k: os.environ[k]
              for k in ("PATH", "HOME", "TERM", "SCOPEPILOT_PACKET")
              if k in os.environ}
if "SCOPEPILOT_REPORT_PATH" in os.environ:
    worker_env["SCOPEPILOT_REPORT_PATH"] = os.environ["SCOPEPILOT_REPORT_PATH"]
out_r = out_w = err_r = err_w = info_r = info_w = None
spawn_argv = list(child_argv)
pass_fds = ()
try:
    out_r, out_w = os.pipe()
    err_r, err_w = os.pipe()
    if (spawn_argv
            and os.path.basename(spawn_argv[0]) == "bwrap"
            and "--chdir" in spawn_argv):
        info_r, info_w = os.pipe()
        os.set_inheritable(info_w, True)
        idx = spawn_argv.index("--chdir")
        spawn_argv = (spawn_argv[:idx] + ["--info-fd", str(info_w)]
                      + spawn_argv[idx:])
        pass_fds = (info_w,)
    proc = subprocess.Popen(spawn_argv, cwd=json.loads(sys.argv[1]),
                            env=worker_env, stdin=subprocess.DEVNULL,
                            stdout=out_w, stderr=err_w,
                            pass_fds=pass_fds, close_fds=True)
except OSError:
    for fd in (out_r, out_w, err_r, err_w, info_r, info_w):
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
    write_diag("spawn-failed", "spawn-failed")
    sys.exit(92)
except Exception:
    for fd in (out_r, out_w, err_r, err_w, info_r, info_w):
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
    write_diag("supervisor-error", "unknown")
    raise
for fd in (out_w, err_w, info_w):
    if fd is not None:
        try:
            os.close(fd)
        except OSError:
            pass
info_fd = info_r
info_buf = b""
os.set_blocking(out_r, False)
os.set_blocking(err_r, False)
pipes = {out_r: "stdout", err_r: "stderr"}
write_diag("running", "started")

def forward_to_log(data):
    view = memoryview(data)
    while view:
        try:
            written = os.write(2, view)
        except InterruptedError:
            continue
        except OSError:
            return
        view = view[written:]

def drain_output():
    # Nonblocking bounded draining prevents a hostile output flood from
    # starving cancellation. Returns the number of chunks consumed.
    progress = 0
    for fd in list(pipes):
        chunks = 0
        while chunks < CHUNKS_PER_LOOP:
            try:
                chunk = os.read(fd, READ_CHUNK)
            except BlockingIOError:
                break
            except InterruptedError:
                continue
            except OSError:
                chunk = b""
            if not chunk:
                try:
                    os.close(fd)
                except OSError:
                    pass
                stream_stats[pipes[fd] + "_eof"] = True
                pipes.pop(fd, None)
                break
            forward_to_log(chunk)
            if pipes.get(fd) == "stderr":
                stream_stats["stderr_bytes"] += len(chunk)
                stderr_capture.feed(chunk)
            else:
                stream_stats["stdout_bytes"] += len(chunk)
            chunks += 1
            progress += 1
    return progress

def finish_capture():
    # ECHILD proves that no worker descendant remains, but not that every
    # pipe write end is closed: a hostile worker may have passed one over a
    # unix socket before dying. Drain only bounded rounds of already-buffered
    # data, then close our read ends. EOF bits are therefore evidence, while
    # capture completion never depends on a foreign fd holder.
    for _ in range(FINAL_DRAIN_ROUNDS):
        if not pipes or drain_output() == 0:
            break
    for fd in list(pipes):
        try:
            os.close(fd)
        except OSError:
            pass
        pipes.pop(fd, None)
    stderr_capture.finish_eof()

def final_startup_classification():
    if not worker_exited:
        return "unknown"
    if worker_rc == 0:
        return "exited-success"
    if worker_rc < 0:
        return "exited-signal"
    return "exited-error"

def write_exit_diag():
    write_diag("exited", final_startup_classification(),
               exit_code=worker_rc, exit_observed=worker_exited)

def write_exit_code():
    if not attempt_dir or not worker_exited:
        return
    tmp = os.path.join(attempt_dir, ".exit_code.tmp")
    try:
        os.makedirs(attempt_dir, mode=0o700, exist_ok=True)
        os.chmod(attempt_dir, 0o700)
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            with os.fdopen(fd, "w") as f:
                f.write(str(worker_rc))
                f.flush()
                os.fsync(f.fileno())
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        os.replace(tmp, os.path.join(attempt_dir, "exit_code"))
        try:
            dfd = os.open(attempt_dir, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass
    except Exception:
        try:
            os.unlink(tmp)
        except Exception:
            pass

def read_start(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[19]
    except Exception:
        return None
worker_start = read_start(proc.pid)
worker_exited = False
worker_rc = 0

def scan_rows():
    # /proc rows are used ONLY to choose signal targets. They are never
    # termination evidence: mixed-time ancestry cannot cause a false empty
    # proof because proof comes solely from waitpid/ECHILD below.
    try:
        rows = {}
        for name in os.listdir("/proc"):
            if not name.isdigit():
                continue
            try:
                with open(f"/proc/{name}/stat") as f:
                    parts = f.read().rsplit(")", 1)[1].split()
                rows[int(name)] = (int(parts[1]), parts[0], parts[19])
            except FileNotFoundError:
                continue
            except Exception:
                return None
    except Exception:
        return None
    return rows

def descendant_pids(rows):
    children = {}
    for pid, row in rows.items():
        children.setdefault(row[0], []).append(pid)
    stack = list(children.get(os.getpid(), ()))
    out = set()
    while stack:
        pid = stack.pop()
        if pid in out or pid not in rows:
            continue
        out.add(pid)
        stack.extend(children.get(pid, ()))
    return out

def signal_pid(pid, start, sig):
    if pid <= 1 or pid == os.getpid() or not start:
        return
    try:
        with open(f"/proc/{pid}/stat") as f:
            parts = f.read().rsplit(")", 1)[1].split()
        # Identity re-check immediately before kill: an exited/reused numeric
        # pid is never signal authority, in the supervisor just as in the
        # coordinator. Zombies need no signal and are reaped by waitpid.
        if parts[0] == "Z" or parts[19] != start:
            return
        os.kill(pid, sig)
    except Exception:
        pass

def signal_descendants(sig):
    targets = {proc.pid: worker_start}
    rows = scan_rows()
    if rows is not None:
        for pid in descendant_pids(rows):
            targets[pid] = rows[pid][2]
    for pid, start in targets.items():
        signal_pid(pid, start, sig)

def reap_children():
    global worker_exited, worker_rc
    while True:
        try:
            pid, status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return True             # ECHILD: authoritative empty lineage
        except InterruptedError:
            continue
        except OSError:
            return False            # ambiguous: no proof
        if pid == 0:
            return False            # children exist, none currently reaped
        if pid == proc.pid:
            try:
                worker_rc = os.waitstatus_to_exitcode(status)
            except Exception:
                worker_rc = 1
            if not worker_exited:
                worker_exited = True
                write_diag("worker-exited", final_startup_classification(),
                           exit_code=worker_rc, exit_observed=True)

# Main termination loop. Scans may miss a fork racing an ancestor's death,
# but containment means that fork remains in this supervisor's waitable
# lineage. Termination proof is therefore independent of scan completeness:
# only ECHILD can end the loop successfully. If a scan keeps missing or a
# descendant cannot be killed, the loop continues and the coordinator's
# bounded cancel fails closed/quarantines instead of releasing slots.
terminate_started = None
natural_exit_cleanup = False
last_signal = 0.0
while True:
    if info_fd is not None:
        info_fd, info_buf = _drain_info(info_fd, info_buf)
    drain_output()
    now = time.monotonic()
    if terminate_started is None:
        if cancel_requested or os.path.exists(cancel_path):
            terminate_started = now
        elif worker_exited:
            terminate_started = now
            natural_exit_cleanup = True
    if reap_children():
        if info_fd is not None:
            info_fd, info_buf = _drain_info(info_fd, info_buf)
            if info_fd is not None:
                try:
                    os.close(info_fd)
                except OSError:
                    pass
                info_fd = None
        if cancel_requested or os.path.exists(cancel_path) or worker_rc < 0:
            _kill_verified_inner()
        finish_capture()
        write_exit_diag()
        write_exit_proof()
        write_exit_code()
        break
    if terminate_started is not None:
        if natural_exit_cleanup:
            sig = signal.SIGKILL
        elif now - terminate_started < 0.40:
            sig = signal.SIGTERM
        else:
            sig = signal.SIGKILL
        if now - last_signal >= 0.05:
            signal_descendants(sig)
            if sig == signal.SIGKILL:
                _kill_verified_inner()
            last_signal = now
    time.sleep(0.02)

rc = worker_rc
if rc < 0:
    signal.signal(-rc, signal.SIG_DFL)
    os.kill(os.getpid(), -rc)
sys.exit(rc)
"""

_LOCAL_SUPERVISOR_SCRIPT = (
    _LOCAL_SUPERVISOR_SCRIPT_TEMPLATE
    .replace("__SCOPEPILOT_STDERR_VOCABULARY__",
             repr(_STDERR_DIAG_VOCABULARY))
    .replace("__SCOPEPILOT_STDERR_PATH_BASENAMES__",
             repr(_STDERR_DIAG_PATH_BASENAMES))
    .replace("__SCOPEPILOT_STDERR_HOME_ROOTS__",
             repr(_STDERR_DIAG_HOME_ROOTS))
    .replace("__SCOPEPILOT_STDERR_ROOT_LABELS__",
             repr(_STDERR_DIAG_ROOT_LABELS))
    .replace("__SCOPEPILOT_STDERR_PUNCTUATION__",
             repr(_STDERR_DIAG_PUNCTUATION))
    .replace("__SCOPEPILOT_STDERR_LABEL_PATTERN__",
             repr(_STDERR_DIAG_LABEL_PATTERN))
)
if "__SCOPEPILOT_STDERR_" in _LOCAL_SUPERVISOR_SCRIPT:
    raise RuntimeError("unbound stderr sanitizer table in supervisor script")


def _covered_path(path, roots):
    real = os.path.realpath(path)
    return any(real == root or real.startswith(root + os.sep)
               for root in roots)


def _validate_launcher_path(path_value, controlled_roots=()):
    """Validate the PATH used to resolve a local launcher.

    Resolution happens in the coordinator before the child cwd or sandbox
    is entered. Relative and empty entries are cwd-dependent and therefore
    unsafe; entries inside the attempt's writable cwd/inbox/rw mounts are
    worker-controlled and cannot authenticate a trusted launcher lookup.
    Absolute entries are canonicalized so neither validation nor execution
    depends on a symlinked or relative spelling."""
    if not isinstance(path_value, str) or not path_value:
        raise RuntimeError("local launcher PATH is empty")
    roots = [os.path.realpath(p) for p in controlled_roots if p]
    entries = []
    for entry in path_value.split(os.pathsep):
        if not entry or not os.path.isabs(entry):
            raise RuntimeError(
                f"local launcher PATH entry is relative or empty: "
                f"{entry!r}")
        canonical = os.path.realpath(entry)
        if _covered_path(canonical, roots):
            raise RuntimeError(
                f"local launcher PATH entry is worker-writable: "
                f"{entry!r}")
        entries.append(canonical)
    return os.pathsep.join(entries)


def _resolve_launcher_executable(exe, path_value):
    """Resolve argv[0] in the coordinator and return the validated absolute
    executable that the child must exec. A slash-bearing relative path is
    deliberately resolved against the COORDINATOR cwd at validation time;
    the worker cwd is never consulted. PATH lookup uses only the validated
    absolute entries from _validate_launcher_path."""
    if not isinstance(exe, str) or not exe:
        raise FileNotFoundError(
            f"local launcher executable not found: {exe!r}")
    if os.sep in exe:
        candidate = exe if os.path.isabs(exe) else os.path.abspath(exe)
    else:
        candidate = shutil.which(exe, path=path_value)
        if candidate is None:
            raise FileNotFoundError(
                f"local launcher executable not found: {exe!r}")
    resolved = os.path.realpath(candidate)
    if not os.path.isfile(resolved):
        raise FileNotFoundError(
            f"local launcher executable not found: {exe!r}")
    if not os.access(resolved, os.X_OK):
        raise PermissionError(
            f"local launcher is not executable: {exe!r}")
    return resolved


_CGROUP_ROOT = "/sys/fs/cgroup"
_SCOPE_UNIT_PREFIX = "sp-att-"
_SCOPE_PROOFS = frozenset({"cgroup-procs-empty-v1", "systemd-unit-gone-v1"})


class _ScopeNotCreatedError(RuntimeError):
    """Raised when systemd-run exited before any transient scope existed."""


class _AmbiguousScopeError(RuntimeError):
    """Raised when scope creation or state cannot be safely verified."""


def _scope_unit_name(attempt_id: str) -> str:
    if not isinstance(attempt_id, str) or not _IDENT.match(attempt_id):
        raise RuntimeError(
            f"local scope: invalid attempt_id for unit name: {attempt_id!r}")
    return f"{_SCOPE_UNIT_PREFIX}{attempt_id}.scope"


def _resolve_host_binary(name: str) -> str:
    path = shutil.which(name)
    if not path:
        for candidate in (f"/usr/bin/{name}", f"/bin/{name}"):
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                path = candidate
                break
    if not path:
        raise RuntimeError(f"local scope: {name} not found on PATH")
    resolved = os.path.realpath(path)
    if not os.path.isfile(resolved) or not os.access(resolved, os.X_OK):
        raise RuntimeError(f"local scope: {name} is not executable: {path!r}")
    return resolved


def _read_proc_cgroup_path(pid: int):
    try:
        with open(f"/proc/{pid}/cgroup") as f:
            for line in f:
                if line.startswith("0::"):
                    rel = line.split("::", 1)[1].strip()
                    return rel if rel.startswith("/") else None
    except OSError:
        return None
    return None


def _normalize_bound_cgroup_path(raw_cg: str, expected_unit: str) -> str:
    if not isinstance(raw_cg, str) or not raw_cg.strip():
        raise ValueError("cgroup_path is empty")
    raw_cg = raw_cg.strip()
    root = os.path.normpath(_CGROUP_ROOT)
    if raw_cg == root or raw_cg.startswith(root + os.sep):
        cg_fs = os.path.normpath(raw_cg)
    elif raw_cg.startswith("/") and not raw_cg.startswith("/sys/"):
        cg_fs = os.path.normpath(root + raw_cg)
    else:
        raise ValueError(f"unbound cgroup_path: {raw_cg!r}")
    if not cg_fs.startswith(root + os.sep):
        raise ValueError(f"cgroup_path outside cgroup root: {cg_fs!r}")
    stem = expected_unit[:-len(".scope")]
    if os.path.basename(cg_fs) not in (expected_unit, stem):
        raise ValueError(
            f"cgroup_path {cg_fs!r} does not match unit {expected_unit!r}")
    return cg_fs


def _validate_bound_scope_record(h: dict):
    """Validate that scope metadata in a handle/intent is strictly bound to
    its attempt_id and cgroup root. Unbound/mismatched records fail closed."""
    if not isinstance(h, dict):
        raise ValueError("handle record is not a dict")
    attempt_id = h.get("attempt_id")
    expected_unit = _scope_unit_name(attempt_id)
    raw_unit = h.get("scope_unit")
    if raw_unit is not None:
        if not isinstance(raw_unit, str) or not raw_unit.strip():
            raise ValueError(f"invalid scope_unit: {raw_unit!r}")
        norm_unit = raw_unit.strip()
        if not norm_unit.endswith(".scope"):
            norm_unit += ".scope"
        if norm_unit != expected_unit:
            raise ValueError(
                f"scope_unit {raw_unit!r} != {expected_unit!r}")
    raw_cg = h.get("cgroup_path")
    cg_fs = (_normalize_bound_cgroup_path(raw_cg, expected_unit)
             if raw_cg is not None else None)
    if raw_unit is None and cg_fs is None:
        raise ValueError("missing scope_unit and cgroup_path")
    return expected_unit, cg_fs


def _has_scope_identity(h: dict) -> bool:
    return isinstance(h, dict) and any(
        k in h for k in ("scope_unit", "cgroup_path", "scope_exit_proof"))


def _systemd_show_unit(unit: str, *, timeout: float = 5.0) -> dict:
    try:
        systemctl = _resolve_host_binary("systemctl")
    except RuntimeError as e:
        return {"ok": False, "error": str(e)}
    try:
        proc = subprocess.run(
            [systemctl, "--user", "show", unit,
             "--property=Id,LoadState,ActiveState,SubState,"
             "ControlGroup,InvocationID"],
            stdin=subprocess.DEVNULL, capture_output=True, text=True,
            timeout=timeout)
    except (subprocess.TimeoutExpired, OSError) as e:
        return {"ok": False, "error": str(e)}
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or f"rc={proc.returncode}").strip()
        return {"ok": False, "error": detail}
    props = {}
    for line in proc.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            props[k.strip()] = v.strip()
    if ("LoadState" not in props or "ActiveState" not in props
            or props.get("Id") not in (None, "", unit)):
        return {"ok": False,
                "error": f"malformed systemctl show output for {unit}"}
    props["ok"] = True
    return props


def _systemd_kill_unit(unit: str, *, sig: str = "SIGKILL",
                       timeout: float = 5.0):
    try:
        systemctl = _resolve_host_binary("systemctl")
    except RuntimeError as e:
        return False, str(e)
    try:
        proc = subprocess.run(
            [systemctl, "--user", "kill", f"--signal={sig}", unit],
            stdin=subprocess.DEVNULL, capture_output=True, text=True,
            timeout=timeout)
    except (subprocess.TimeoutExpired, OSError) as e:
        return False, str(e)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or f"rc={proc.returncode}").strip()
        return False, detail
    return True, ""


def _read_cgroup_dir_state(cg_fs: str, expected_inode=None) -> dict:
    """Read kernel cgroup v2 directory liveness and PIDs. Any unreadable or
    malformed file or inode mismatch returns an error (fail closed)."""
    try:
        st = os.stat(cg_fs)
    except FileNotFoundError:
        return {"exists": False}
    except OSError as e:
        return {"exists": None, "error": f"stat {cg_fs}: {e}"}
    if not stat.S_ISDIR(st.st_mode):
        return {"exists": None, "error": f"cgroup path is not a dir: {cg_fs}"}
    if expected_inode is not None:
        try:
            exp = list(expected_inode)
        except TypeError:
            return {"exists": True, "inode_mismatch": True,
                    "error": "invalid recorded cgroup_inode"}
        if len(exp) != 2 or exp != [st.st_dev, st.st_ino]:
            return {
                "exists": True, "inode_mismatch": True,
                "error": f"cgroup inode mismatch: expected {exp}, "
                         f"got {[st.st_dev, st.st_ino]}"}
    pids = []
    stack = [cg_fs]
    while stack:
        cur = stack.pop()
        procs_path = os.path.join(cur, "cgroup.procs")
        try:
            with open(procs_path) as f:
                raw = f.read()
        except FileNotFoundError:
            if cur == cg_fs:
                return {"exists": False}
            continue
        except OSError as e:
            return {"exists": True, "error": f"read {procs_path}: {e}"}
        for tok in raw.split():
            if not tok.isdigit() or int(tok) <= 0:
                return {"exists": True,
                        "error": f"malformed cgroup.procs token {tok!r}"}
            pids.append(int(tok))
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(entry.path)
        except FileNotFoundError:
            if cur == cg_fs:
                return {"exists": False}
        except OSError as e:
            return {"exists": True, "error": f"scan {cur}: {e}"}

    populated = None
    events_path = os.path.join(cg_fs, "cgroup.events")
    try:
        with open(events_path) as f:
            for line in f:
                parts = line.split()
                if len(parts) == 2 and parts[0] == "populated":
                    if parts[1] in ("0", "1"):
                        populated = (parts[1] == "1")
                    else:
                        return {"exists": True,
                                "error": f"malformed cgroup.events: {line!r}"}
    except FileNotFoundError:
        pass
    except OSError as e:
        return {"exists": True, "error": f"read {events_path}: {e}"}
    return {"exists": True, "pids": sorted(set(pids)), "populated": populated}


def _write_cgroup_kill(cg_fs: str, *, expected_inode=None) -> None:
    if expected_inode is not None:
        st = os.stat(cg_fs)
        if list(expected_inode) != [st.st_dev, st.st_ino]:
            raise RuntimeError(
                "refusing cgroup.kill on mismatched cgroup inode")
    kill_path = os.path.join(cg_fs, "cgroup.kill")
    with open(kill_path, "w") as f:
        f.write("1\n")


def _observe_scope_state(h: dict):
    """Authoritative D-228 scope observation:
    - ('live', info): processes still live in the scope's cgroup
    - ('empty', info): verified cgroup dir exists with empty cgroup.procs
      (and populated=0) and no unit identity conflict
    - ('gone', info): cgroup dir absent and systemd confirms unit gone
    - ('ambiguous', info): any error, unreadable cgroup, missing systemd
      confirmation, or unit/inode identity mismatch."""
    try:
        unit, cg_fs = _validate_bound_scope_record(h)
    except (ValueError, RuntimeError) as e:
        return "ambiguous", {"reason": str(e), "identity_mismatch": True}

    expected_inode = h.get("cgroup_inode")
    expected_inv = h.get("scope_invocation_id")

    if cg_fs is not None:
        cg = _read_cgroup_dir_state(cg_fs, expected_inode=expected_inode)
        if cg.get("inode_mismatch"):
            return "ambiguous", {"reason": cg["error"],
                                 "identity_mismatch": True}
        if cg.get("error"):
            return "ambiguous", {"reason": cg["error"]}
        if cg.get("exists") is True:
            if cg["pids"] or cg.get("populated") is True:
                return "live", {"pids": cg["pids"],
                                "populated": cg.get("populated")}
            show = _systemd_show_unit(unit)
            if not show.get("ok"):
                return "ambiguous", {
                    "reason": show.get("error") or "systemctl show failed"}
            ac = show.get("ActiveState", "")
            ls = show.get("LoadState", "")
            sub = show.get("SubState", "")
            inv = show.get("InvocationID", "")
            live_cg = show.get("ControlGroup", "")
            if (expected_inv and inv and inv != expected_inv
                    and ac in ("active", "activating", "deactivating",
                               "reloading")):
                return "ambiguous", {
                    "reason": "scope InvocationID mismatch",
                    "identity_mismatch": True}
            if live_cg:
                try:
                    live_cg_fs = _normalize_bound_cgroup_path(live_cg, unit)
                except ValueError as e:
                    return "ambiguous", {
                        "reason": str(e), "identity_mismatch": True}
                if live_cg_fs != cg_fs:
                    return "ambiguous", {
                        "reason": f"ControlGroup mismatch: {live_cg_fs}",
                        "identity_mismatch": True}
            return "empty", {"load_state": ls, "active_state": ac,
                             "sub_state": sub}

    show = _systemd_show_unit(unit)
    if not show.get("ok"):
        return "ambiguous", {
            "reason": show.get("error") or "systemctl show failed"}
    ls = show.get("LoadState", "")
    ac = show.get("ActiveState", "")
    sub = show.get("SubState", "")
    live_cg = show.get("ControlGroup", "")
    inv = show.get("InvocationID", "")
    if expected_inv and inv and inv != expected_inv and ls != "not-found":
        return "ambiguous", {
            "reason": "scope InvocationID mismatch",
            "identity_mismatch": True}
    if live_cg:
        try:
            live_cg_fs = _normalize_bound_cgroup_path(live_cg, unit)
        except ValueError as e:
            return "ambiguous", {"reason": str(e), "identity_mismatch": True}
        if cg_fs is not None and live_cg_fs != cg_fs:
            return "ambiguous", {
                "reason": f"ControlGroup mismatch: {live_cg_fs}",
                "identity_mismatch": True}
        cg_live = _read_cgroup_dir_state(
            live_cg_fs, expected_inode=expected_inode)
        if cg_live.get("inode_mismatch"):
            return "ambiguous", {"reason": cg_live["error"],
                                 "identity_mismatch": True}
        if cg_live.get("error"):
            return "ambiguous", {"reason": cg_live["error"]}
        if cg_live.get("exists") is True:
            if cg_live["pids"] or cg_live.get("populated") is True:
                return "live", {"pids": cg_live["pids"],
                                "populated": cg_live.get("populated")}
            return "empty", {"load_state": ls, "active_state": ac,
                             "sub_state": sub}
        if ac in ("active", "activating", "deactivating", "reloading"):
            return "ambiguous", {
                "reason": f"unit {ac}/{sub} while cgroup missing",
                "provisional": ac == "activating"}
    if ls == "not-found" and ac == "inactive" and not live_cg:
        return "gone", {"load_state": ls, "active_state": ac,
                        "sub_state": sub}
    if (ls == "loaded" and ac in ("inactive", "failed")
            and sub in ("dead", "failed", "") and not live_cg):
        return "gone", {"load_state": ls, "active_state": ac,
                        "sub_state": sub}
    return "ambiguous", {
        "reason": f"unexpected systemd state LoadState={ls!r} "
                  f"ActiveState={ac!r} SubState={sub!r}",
        "provisional": ac == "activating" or ls == "not-found"}


class LocalRunner:
    """Runs an enrolled localhost CLI (backend 'local'). The account's
    `launcher` is an argv template; `{packet}` inside an argument is
    replaced by the packet's approved prompt (the short `_prompt`
    summary only when the packet carries none), `{packet_file}` by a
    JSON file holding that same prompt plus the packet, `{model}` from
    the authorized packet/catalog metadata, and the child is spawned in
    `packet['cwd']` when the packet provides one. The full packet JSON
    is always passed as SCOPEPILOT_PACKET. Pids and D-228 transient
    systemd user scope identity are tracked on disk for reconciliation.

    Workers run under a subreaper supervisor inside a dedicated
    transient cgroup v2 user scope (`sp-att-<attempt-id>.scope`) and
    bubblewrap mount/namespace isolation (catalog/manual D-12 empty
    rootfs via `sandbox.sandbox_argv` when carrying a catalog sandbox
    profile without D-201 overrides, or M17/M22 D-201 `_sandbox_argv`
    with `/run/user`, `/run/dbus`, `/run/systemd` masked for legacy and
    path-enrolled manual accounts; `SCOPEPILOT_WORKER_SANDBOX=off` is
    only permitted for audited non-catalog overrides). Output is
    appended to `<data>/logs/<attempt>.log` with bounded diagnostic
    capture and durable `exit_code`. Cancellation writes 1 to
    `<cgroup>/cgroup.kill` (fallback `systemctl --user kill`) and
    verifies termination solely via empty `cgroup.procs` or unit gone.
    """

    name = "local"
    _PLACEHOLDER_RE = re.compile(r"\{(?:packet|packet_file|model)\}")
    term_grace = 0.5
    kill_grace = 1.0
    tree_poll = 0.02
    tree_stable_grace = 0.05
    scope_kill_timeout = 4.0
    scope_start_timeout = 10.0

    def observe_scope_state(self, record: dict, *, kernel_observer=None):
        return (kernel_observer or _observe_scope_state)(record)

    def __init__(self, state_path: str, *, term_grace: float | None = None):
        self.state_path = state_path
        self._intents = IntentStore(state_path + ".intents")
        self.data_dir = os.path.dirname(os.path.abspath(state_path)) or "."
        self._attempts_dir = state_path + ".attempts"
        self._lock_path = state_path + ".lock"
        self._procs = {}
        if term_grace is not None:
            self.term_grace = term_grace

    @contextlib.contextmanager
    def _state_lock(self):
        d = os.path.dirname(os.path.abspath(self.state_path)) or "."
        _makedirs_durable(d)
        with open(self._lock_path, "a") as f:
            os.chmod(self._lock_path, 0o600)
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)

    def _prompt(self, packet: dict) -> str:
        return (f"Task {packet.get('task_id', '?')} "
                f"r{packet.get('task_revision', '?')}: implement the task "
                f"contract. Base {packet.get('base_sha')}. Allowed paths: "
                f"{packet.get('allowed_paths')}. Reply with the candidate "
                f"git SHA and a worker report.")

    @staticmethod
    def _path_list(value, field):
        if value is None:
            return []
        if isinstance(value, (str, bytes)):
            raise RuntimeError(f"local packet: {field} must be a list")
        try:
            paths = list(value)
        except TypeError as e:
            raise RuntimeError(
                f"local packet: {field} must be a list") from e
        if any(not isinstance(p, str) or not os.path.isabs(p)
               for p in paths):
            raise RuntimeError(
                f"local packet: {field} must contain absolute paths")
        return paths

    def _account_sandbox_paths(self, packet):
        """T1 enrollment interface: sandbox_ro_paths/sandbox_rw_paths are
        JSON columns on the account row. Packet keys of the same names (or
        the short sandbox_ro/sandbox_rw aliases) win for direct runner use;
        production packets carry only account_id, so read the enrollment
        row from the data dir backing this runner state file."""
        ro = rw = None
        if "sandbox_ro_paths" in packet:
            ro = packet["sandbox_ro_paths"]
        elif "sandbox_ro" in packet:
            ro = packet["sandbox_ro"]
        if "sandbox_rw_paths" in packet:
            rw = packet["sandbox_rw_paths"]
        elif "sandbox_rw" in packet:
            rw = packet["sandbox_rw"]
        account_id = packet.get("account_id")
        db_path = os.path.join(self.data_dir, "scopepilot.db")
        if account_id and (ro is None or rw is None) \
                and os.path.exists(db_path):
            try:
                conn = sqlite3.connect(db_path)
                try:
                    row = conn.execute(
                        "SELECT sandbox_ro_paths, sandbox_rw_paths"
                        " FROM accounts WHERE account_id=?",
                        (account_id,)).fetchone()
                finally:
                    conn.close()
            except sqlite3.Error as e:
                raise RuntimeError(
                    f"local packet: sandbox paths for account "
                    f"{account_id!r} unavailable: {e}") from e
            if row:
                if ro is None:
                    ro = json.loads(row[0] or "[]")
                if rw is None:
                    rw = json.loads(row[1] or "[]")
        return (self._path_list(ro, "sandbox_ro_paths"),
                self._path_list(rw, "sandbox_rw_paths"))

    def _record_sandbox_disabled(self, packet, reason):
        """Audit the operator override on the attempt row's event stream
        before any unsandboxed spawn. Direct runner use without a
        coordinator DB has no attempt stream to write."""
        db_path = os.path.join(self.data_dir, "scopepilot.db")
        if not os.path.exists(db_path):
            return
        payload = json.dumps({
            "override": "SCOPEPILOT_WORKER_SANDBOX=off",
            "reason": reason})
        try:
            conn = sqlite3.connect(db_path)
            try:
                record_event(
                    conn, "attempt.sandbox_disabled", "coordinator",
                    project_id=packet.get("project_id"),
                    attempt_id=packet.get("attempt_id"), payload=payload,
                    now=time.time())
                conn.commit()
            finally:
                conn.close()
        except sqlite3.Error as e:
            raise RuntimeError(
                "local runner: could not record sandbox disablement") from e

    def _resolve_inbox(self, packet, cwd):
        """Locate the attempt push inbox without trusting the worker: an
        explicit packet path first, then the conventional data-dir inbox.
        The checkout is worker-writable, so its remote configuration is
        never evidence and host Git is never invoked in it here."""
        attempt_id = packet["attempt_id"]
        inbox = packet.get("inbox") or packet.get("push_inbox")
        if inbox:
            if not os.path.isabs(inbox) or not os.path.isdir(inbox):
                raise RuntimeError(
                    f"local packet: inbox is not a directory: {inbox!r}")
            return os.path.realpath(inbox)
        candidate = os.path.join(self.data_dir, "inbox",
                                 f"{attempt_id}.git")
        if os.path.isdir(candidate):
            return os.path.realpath(candidate)
        return None

    def _open_log(self, attempt_id):
        if not _IDENT.match(str(attempt_id)):
            raise RuntimeError(
                f"local packet: unsafe attempt_id for log path: "
                f"{attempt_id!r}")
        logdir = os.path.join(self.data_dir, "logs")
        # Output capture is operational evidence, not an AC-S3 spawn
        # record: do not add a new durability barrier before the spawn.
        os.makedirs(logdir, exist_ok=True)
        os.chmod(logdir, 0o700)
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        flags |= getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(os.path.join(logdir, f"{attempt_id}.log"),
                     flags, 0o600)
        try:
            os.fchmod(fd, 0o600)
        except Exception:
            os.close(fd)
            raise
        return fd

    def provider_diagnostic_path(self, attempt_id):
        """Coordinator-owned structured diagnostic path for one attempt.

        The file is written atomically by the trusted local supervisor and
        is the supported no-log interface for harnesses. It contains only
        bounded sanitized output plus classification labels — never raw
        provider output or auth-file contents."""
        if not _IDENT.match(str(attempt_id)):
            raise RuntimeError(
                f"local packet: unsafe attempt_id for diagnostic path: "
                f"{attempt_id!r}")
        return os.path.join(self.data_dir, "local-diagnostics",
                            f"{attempt_id}.json")

    def _attempt_child_home(self, attempt_id):
        """Return the recorded child HOME for `attempt_id`, or '' if unknown."""
        try:
            handles = self._load().get("handles") or {}
        except Exception:
            handles = {}
        for h in handles.values():
            if isinstance(h, dict) and h.get("attempt_id") == attempt_id:
                ch = h.get("child_home")
                if isinstance(ch, str) and ch:
                    return ch
        try:
            intent = self._intents.read(attempt_id)
        except Exception:
            intent = None
        if isinstance(intent, dict):
            ch = intent.get("child_home")
            if isinstance(ch, str) and ch:
                return ch
        return ""

    def read_provider_diagnostic(self, attempt_id):
        """Read the bounded provider diagnostic without touching worker logs.

        Missing, oversized, malformed or mismatched input fails closed to an
        unavailable/unknown object with the same schema. Valid input is
        re-bounded and every stderr line is passed through the production
        allowlist sanitizer again before it is returned."""
        path = self.provider_diagnostic_path(attempt_id)
        try:
            with open(path, "rb") as f:
                raw = f.read(LOCAL_PROVIDER_DIAG_MAX_BYTES + 1)
        except FileNotFoundError:
            return _local_diag_unavailable(attempt_id, path, "missing")
        except OSError:
            return _local_diag_unavailable(attempt_id, path, "unreadable")
        if len(raw) > LOCAL_PROVIDER_DIAG_MAX_BYTES:
            return _local_diag_unavailable(attempt_id, path, "oversized")
        try:
            diag = json.loads(raw.decode("utf-8", "replace"))
            child_home = self._attempt_child_home(attempt_id)
            return _normalize_local_provider_diag(
                diag, attempt_id=attempt_id, path=path, child_home=child_home)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError,
                TypeError):
            return _local_diag_unavailable(attempt_id, path, "malformed")

    @staticmethod
    def _covered(path, bound):
        return any(path == b or path.startswith(b + os.sep) for b in bound)

    def _sandbox_argv(self, *, bwrap, cwd, cwd_present, inbox, env,
                        network="shared",
                      packet_file, sandbox_ro, sandbox_rw):
        """Build the local-worker mount/pid/ipc namespaces. Broad masks come
        first and specific re-exposures after them; rw workdir/inbox mounts come
        last so an account-declared ro ancestor cannot make the attempt's
        required outputs read-only. The canonical repos root is masked so
        the inbox pre-receive hook takes its sandboxed no-op path and the
        coordinator remains the only canonical writer."""
        home = env.get("HOME")
        if not isinstance(home, str) or not os.path.isabs(home) \
                or home == os.sep:
            raise RuntimeError(
                f"local sandbox: HOME must be an absolute non-root path, "
                f"got {home!r}")
        argv = [bwrap, "--unshare-pid", "--unshare-ipc",
                "--ro-bind", "/", "/",
                "--tmpfs", "/tmp", "--dev", "/dev", "--proc", "/proc"]
        repos = os.path.join(self.data_dir, "repos")
        if os.path.isdir(repos):
            argv += ["--tmpfs", repos]
        runtime_socket_masks = [
            path for path in ("/run/user", "/run/dbus", "/run/systemd")
            if os.path.isdir(path)]
        # Hide host runtime sockets (/run/user/<uid>/bus, systemd, dbus,
        # keyring) so AF_UNIX connect() cannot reach systemd or D-Bus to
        # escape the attempt's cgroup v2 scope (D-228 / AC-S1 / D-233).
        for runtime_dir in runtime_socket_masks:
            argv += ["--tmpfs", runtime_dir]
        resolv_real = os.path.realpath("/etc/resolv.conf")
        if os.path.isfile(resolv_real) and self._covered(
                resolv_real, runtime_socket_masks):
            # systemd-resolved keeps the real file beneath a masked runtime dir.
            argv += ["--ro-bind", resolv_real, resolv_real]
        home_tmpfs = os.path.realpath(home) != os.path.realpath("/tmp")
        if home_tmpfs:
            argv += ["--tmpfs", home]

        mounts = []
        seen = set()

        def add_mount(mode, path):
            if (mode, path) in seen:
                return
            seen.add((mode, path))
            real = os.path.realpath(path)
            mounts.append((real.count(os.sep), real,
                           0 if mode == "--ro-bind" else 1, mode, path))

        for path in sandbox_ro:
            add_mount("--ro-bind", path)
        bound_rw = []
        for path in sandbox_rw:
            add_mount("--bind", path)
            bound_rw.append(os.path.realpath(path))
        required_rw = []
        if cwd_present:
            required_rw.append(os.path.realpath(cwd))
        if inbox:
            required_rw.append(os.path.realpath(inbox))
        for path in required_rw:
            if path not in bound_rw:
                add_mount("--bind", path)
                bound_rw.append(path)

        # Parents before children; when both modes name one target the rw
        # bind is last. realpath is only an ordering key — the bind itself
        # keeps the enrolled spelling P -> P.
        mounts.sort(key=lambda m: (m[0], m[1], m[2]))
        for _, _, _, mode, path in mounts:
            argv += [mode, path, path]
        packet_real = (os.path.realpath(packet_file)
                       if packet_file else None)
        if packet_real and not self._covered(packet_real, list(bound_rw)):
            argv += ["--ro-bind", packet_real, packet_real]
        if home_tmpfs:
            # After every mountpoint under HOME exists: the privacy tmpfs
            # itself is read-only, while the non-recursive remount leaves
            # declared rw children and the attempt mounts writable.
            argv += ["--remount-ro", home]
        for runtime_dir in runtime_socket_masks:
            if not self._covered(runtime_dir, bound_rw):
                argv += ["--remount-ro", runtime_dir]
        argv += ["--die-with-parent", "--new-session"]
        if cwd_present:
            argv += ["--chdir", os.path.realpath(cwd)]
        if network != "shared":
            return sandbox.isolated_network_argv(
                argv, inbox or cwd, network=network)
        argv.append("--")
        return argv

    @staticmethod
    def _await_scope_entry(proc, attempt_id, scope_unit, *, timeout=10.0):
        """Wait until `systemd-run` has placed `proc.pid` into the bound
        transient user scope and return its cgroup/unit launch identity.
        Raises _ScopeNotCreatedError when non-creation is proven, or
        _AmbiguousScopeError on collision, timeout, or systemd error."""
        deadline = time.monotonic() + timeout
        while True:
            rel_path = _read_proc_cgroup_path(proc.pid)
            if rel_path and os.path.basename(rel_path) == scope_unit:
                try:
                    cg_fs = _normalize_bound_cgroup_path(rel_path, scope_unit)
                except ValueError as e:
                    raise _AmbiguousScopeError(str(e)) from e
                if (os.path.isdir(cg_fs)
                        and os.path.exists(os.path.join(cg_fs, "cgroup.procs"))):
                    try:
                        st = os.stat(cg_fs)
                        cg_inode = [st.st_dev, st.st_ino]
                    except OSError as e:
                        err = _AmbiguousScopeError(
                            f"stat {cg_fs} failed: {e}")
                        err.partial_scope = {
                            "scope_unit": scope_unit, "cgroup_path": cg_fs}
                        raise err from e
                    show = _systemd_show_unit(scope_unit)
                    if not show.get("ok"):
                        err = _AmbiguousScopeError(
                            show.get("error") or "systemctl show failed")
                        err.partial_scope = {
                            "scope_unit": scope_unit, "cgroup_path": cg_fs,
                            "cgroup_inode": cg_inode}
                        raise err
                    live_cg = show.get("ControlGroup", "")
                    if live_cg:
                        try:
                            show_cg = _normalize_bound_cgroup_path(
                                live_cg, scope_unit)
                        except ValueError as e:
                            err = _AmbiguousScopeError(str(e))
                            err.partial_scope = {
                                "scope_unit": scope_unit,
                                "cgroup_path": cg_fs,
                                "cgroup_inode": cg_inode}
                            raise err from e
                        if show_cg != cg_fs:
                            err = _AmbiguousScopeError(
                                f"ControlGroup mismatch: {show_cg} != {cg_fs}")
                            err.partial_scope = {
                                "scope_unit": scope_unit,
                                "cgroup_path": cg_fs,
                                "cgroup_inode": cg_inode}
                            raise err
                    inv_id = show.get("InvocationID") or None
                    return {
                        "scope_unit": scope_unit,
                        "cgroup_path": cg_fs,
                        "cgroup_inode": cg_inode,
                        "scope_invocation_id": inv_id,
                    }
            if proc.poll() is not None:
                show = _systemd_show_unit(scope_unit)
                if not show.get("ok"):
                    raise _AmbiguousScopeError(
                        f"systemd-run exited {proc.returncode}; "
                        f"systemctl show failed: {show.get('error')}")
                if (show.get("LoadState") == "not-found"
                        and show.get("ActiveState") == "inactive"
                        and not show.get("ControlGroup")):
                    raise _ScopeNotCreatedError(
                        f"systemd-run exited {proc.returncode} without "
                        f"creating scope {scope_unit}")
                raise _AmbiguousScopeError(
                    f"scope {scope_unit} already loaded or active "
                    f"(LoadState={show.get('LoadState')!r}, "
                    f"ActiveState={show.get('ActiveState')!r})")
            if time.monotonic() >= deadline:
                raise _AmbiguousScopeError(
                    f"timed out waiting for {scope_unit} cgroup entry")
            time.sleep(0.01)

    @staticmethod
    def _authorize_launch(launch_w, cancel_path):
        """Authorize exactly one supervisor worker Popen through the
        coordinator-visible launch gate. A cancellation marker already
        present before activation refuses the launch; if the marker appears
        after the byte is written, termination is handled by the cgroup
        scope and supervisor containment rather than by pretending
        activation can be recalled."""
        if os.path.exists(cancel_path):
            raise RuntimeError(
                "local launch cancelled before worker start")
        written = os.write(launch_w, b"G")
        if written != 1:
            raise RuntimeError("local launch authorization truncated")

    @staticmethod
    def _write_cancel_request(path):
        """Create the supervisor-visible cancellation marker. Existence is
        the protocol; content is diagnostic only. The marker is outside the
        worker-writable worktree/inbox and therefore is coordinator-owned."""
        if not path:
            return
        _write_durable(path, "cancelled\n")

    @staticmethod
    def _catalog_profile(packet):
        catalog = packet.get("catalog")
        if not isinstance(catalog, dict):
            raise RuntimeError(
                "local packet catalog sandbox profile must be a dict")
        missing = [k for k in ("agent_id", "env", "sandbox_rw_paths",
                               "models")
                   if k not in catalog]
        if missing:
            raise RuntimeError(
                "local catalog sandbox profile missing required fields: "
                + ", ".join(missing))
        if not isinstance(catalog["env"], dict):
            raise RuntimeError("local catalog env must be a dict")
        if not isinstance(catalog["sandbox_rw_paths"], (list, tuple)):
            raise RuntimeError("local catalog sandbox_rw_paths must be a list")
        if not isinstance(catalog["models"], dict):
            raise RuntimeError("local catalog models must be a dict")
        if catalog.get("manual"):
            if catalog["sandbox_rw_paths"]:
                raise RuntimeError(
                    "manual local sandbox profile cannot declare extra rw paths")
            if catalog["models"] or catalog.get("default_model") is not None:
                raise RuntimeError(
                    "manual local sandbox profile cannot declare catalog models")
        return catalog

    @staticmethod
    def _catalog_env(packet, catalog):
        """Construct the scrubbed catalog-account child environment.

        Only HOME and the fixed provider-config variables in
        sandbox.CATALOG_ACCOUNT_ENV may come from the catalog (manual
        non-catalog accounts are restricted strictly to HOME inside
        inbox). They are paths, so they must expand to absolute paths;
        arbitrary operator variables and credential-looking values remain
        fail-closed in sandbox_argv.
        """
        env = {
            "HOME": os.path.realpath(os.path.expanduser("~")),
            "TERM": os.environ.get("TERM", "xterm"),
            "LANG": os.environ.get("LANG", "C.UTF-8"),
            "SCOPEPILOT_PACKET": json.dumps(packet),
        }
        manual = bool(catalog.get("manual"))
        allowed = (frozenset({"HOME"}) if manual
                   else sandbox.CATALOG_ACCOUNT_ENV)
        for key, value in catalog["env"].items():
            key = str(key)
            if key not in allowed:
                raise RuntimeError(
                    f"local catalog env {key!r} is outside the fixed "
                    "catalog account allowlist")
            if not isinstance(value, str) or not value:
                raise RuntimeError(
                    f"local catalog env {key} must be a non-empty path")
            expanded = os.path.expanduser(value)
            if not os.path.isabs(expanded):
                raise RuntimeError(
                    f"local catalog env {key} must expand to an absolute "
                    f"path, got {value!r}")
            env[key] = os.path.realpath(expanded)
        if manual and "HOME" not in catalog["env"]:
            raise RuntimeError(
                "manual local sandbox profile must set HOME inside inbox")
        return env

    @staticmethod
    def _hardcoded_launcher_models(launcher):
        """Extract any hard-coded model arguments from launcher tokens."""
        tokens = shlex.split(launcher)
        hardcoded = []
        i = 0
        while i < len(tokens):
            tok = tokens[i]
            if tok in ("-m", "--model"):
                if i + 1 >= len(tokens):
                    raise RuntimeError(
                        "local catalog launcher has trailing model flag "
                        "without a value; refusing launch")
                val = tokens[i + 1]
                if "{model}" not in val:
                    hardcoded.append(val)
                i += 2
                continue
            if tok.startswith("--model="):
                val = tok.split("=", 1)[1]
                if "{model}" not in val:
                    hardcoded.append(val)
            elif tok.startswith("-m="):
                val = tok.split("=", 1)[1]
                if "{model}" not in val:
                    hardcoded.append(val)
            i += 1
        return hardcoded

    @classmethod
    def _catalog_model(cls, packet, launcher, catalog):
        if catalog.get("signed_out"):
            raise RuntimeError(
                "local catalog account is signed-out; refusing launch")
        needs_model = "{model}" in launcher
        hardcoded = cls._hardcoded_launcher_models(launcher)
        model = packet.get("model")
        if model is None:
            model = catalog.get("default_model")
        if needs_model and not model:
            raise RuntimeError(
                "local catalog launcher needs {model} but the catalog "
                "has no default model; refusing to launch a literal "
                "placeholder")
        if catalog.get("manual"):
            if model is not None:
                if (not isinstance(model, str) or not model
                        or "{" in model or "}" in model):
                    raise RuntimeError(
                        f"local catalog model {model!r} is invalid (fail closed)")
                if catalog.get("authorized_model") != model:
                    raise RuntimeError(
                        f"manual local model {model!r} was not authorized at "
                        "dispatch; refusing launch")
            for hc in hardcoded:
                if not hc or catalog.get("authorized_model") != hc:
                    raise RuntimeError(
                        f"manual local launcher hard-codes unauthorized model "
                        f"{hc!r}; refusing launch")
            return model
        if model is None:
            if hardcoded or "default_model" in catalog or catalog.get("models"):
                raise RuntimeError(
                    "local catalog account has no authorized model or "
                    "default_model; refusing launch")
            return None
        if not isinstance(model, str) or not model or "{" in model or "}" in model:
            raise RuntimeError(
                f"local catalog model {model!r} is invalid (fail closed)")
        models = catalog["models"]
        spec = models.get(model)
        if spec is None:
            raise RuntimeError(
                f"local catalog model {model!r} is not offered by account "
                f"{packet.get('account_id')}; refusing launch")
        live = catalog.get("live_models")
        if live is not None and model not in live:
            raise RuntimeError(
                f"local catalog model {model!r} is unavailable in the "
                "account's live model list; refusing launch")
        if not isinstance(spec, dict):
            raise RuntimeError(
                f"local catalog model {model!r} has a malformed policy")
        if spec.get("status", "unavailable") != "available":
            raise RuntimeError(
                f"local catalog model {model!r} is unavailable; refusing "
                "launch")
        tier = spec.get("tier")
        if tier == "unknown" or tier not in (None, "free", "paid"):
            raise RuntimeError(
                f"local catalog model {model!r} has unknown tier {tier!r}; "
                "refusing launch")
        paid = spec.get("paid")
        if not isinstance(paid, bool):
            raise RuntimeError(
                f"local catalog model {model!r} has missing paid flag; "
                "refusing launch")
        if (tier == "paid" and not paid) or (tier == "free" and paid):
            raise RuntimeError(
                f"local catalog model {model!r} has inconsistent tier/paid "
                "policy; refusing launch")
        try:
            projected = float(catalog.get("authorized_projected_usd") or 0.0)
        except (TypeError, ValueError):
            projected = 0.0
        if paid and projected <= 0:
            raise RuntimeError(
                f"local catalog paid model {model!r} has no positive "
                "authorized projected spend; refusing launch at zero spend")
        provider = catalog.get("provider")
        for hc in hardcoded:
            allowed_hc = {model}
            if isinstance(provider, str) and provider:
                allowed_hc.add(f"{provider}/{model}")
                if provider == "ollama":
                    allowed_hc.add(f"ollama/{model}-32k")
            if hc not in allowed_hc:
                raise RuntimeError(
                    f"local catalog launcher hard-codes model {hc!r} which "
                    f"cannot be proven authorized for {model!r}; refusing "
                    "launch")
        return model

    @staticmethod
    def _prepare_catalog_rw(catalog):
        paths = []
        for raw in catalog["sandbox_rw_paths"]:
            if not isinstance(raw, str) or not raw:
                raise RuntimeError(
                    f"local catalog sandbox rw path must be a non-empty "
                    f"string, got {raw!r}")
            path = os.path.realpath(os.path.expanduser(raw))
            if not os.path.isabs(path):
                raise RuntimeError(
                    f"local catalog sandbox rw path must be absolute, "
                    f"got {raw!r}")
            # The catalog declares provider-owned config leaves. They are
            # only normalized here; sandbox_argv validates the boundary
            # before creating any missing leaf, and credential files are
            # never read or copied.
            paths.append(path)
        return paths

    def start(self, packet: dict) -> str:
        attempt_id = packet["attempt_id"]
        scope_unit = _scope_unit_name(attempt_id)
        scope_unit_arg = scope_unit[:-len(".scope")]
        handle = f"local-{attempt_id}"
        with self._state_lock():
            existing = self._load().get("handles", {})
            if handle in existing or self._intents.exists(attempt_id):
                raise RuntimeError(
                    f"local scope reuse refused: {handle!r} already has "
                    f"persisted launch state")
        # AC-S3 / D-228: durable intent BEFORE any spawn — records the
        # bound scope unit first so a crash between this write and the
        # durable handle leaves residue probe() must read as 'unknown'.
        self._intents.write(
            attempt_id, "local", extra={"scope_unit": scope_unit})
        attempt_dir = os.path.join(self._attempts_dir, attempt_id)
        log_fd = None
        proof_r = None
        proof_path = None
        proof_nonce = None
        launch_r = None
        launch_w = None
        cancel_path = None
        try:
            prompt = (packet["prompt"] if "prompt" in packet
                      else self._prompt(packet))
            launcher = packet.get("launcher")
            if not isinstance(launcher, str) or not launcher.strip():
                raise RuntimeError("account has no launcher configured")
            cwd_present = "cwd" in packet
            cwd = packet.get("cwd")
            if cwd_present and (not isinstance(cwd, str) or not cwd
                                or not os.path.isdir(cwd)):
                raise RuntimeError(
                    f"local packet: cwd is not a directory: {cwd!r}")
            has_catalog = "catalog" in packet
            requires_isolation = True
            if requires_isolation:
                missing = [k for k in ("attempt_id", "account_id", "cwd",
                                       "inbox", "launcher")
                           if not packet.get(k)]
                if not has_catalog:
                    missing.append("catalog")
                if missing:
                    raise RuntimeError(
                        "local packet missing required sandbox isolation "
                        f"fields: {', '.join(missing)}; refusing unsandboxed "
                        "launch")
                catalog = self._catalog_profile(packet)
                cwd_present = True
                cwd = packet["cwd"]
                inbox = packet["inbox"]
                for field, path in (("cwd", cwd), ("inbox", inbox)):
                    if (not isinstance(path, str) or not os.path.isabs(path)
                            or not os.path.isdir(path)):
                        raise RuntimeError(
                            f"local packet {field} must be an existing "
                            f"absolute directory, got {path!r}")
                # Resolve only the coordinator-owned inbox directory. Never
                # realpath the report leaf: a preexisting worker symlink must
                # be refused by O_NOFOLLOW at collection, not retarget the
                # contracted fixed path outside the inbox.
                report_path = os.path.join(os.path.realpath(inbox),
                                           "worker-report.json")
                env = self._catalog_env(packet, catalog)
                env["SCOPEPILOT_REPORT_PATH"] = report_path
                model = self._catalog_model(packet, launcher, catalog)
                rw_paths = self._prepare_catalog_rw(catalog)
                sandbox_ro, sandbox_rw = self._account_sandbox_paths(packet)
                sandbox_off = os.environ.get(
                    "SCOPEPILOT_WORKER_SANDBOX") == "off"
                manual = bool(catalog.get("manual"))
                # Real catalog accounts always use D-12 sandbox.sandbox_argv.
                # Manual accounts with no D-201 path enrollments and no
                # SCOPEPILOT_WORKER_SANDBOX=off override also use D-12
                # sandbox.sandbox_argv; D-201 path-enrolled or override manual
                # accounts keep M17/M22 _sandbox_argv / override behavior.
                use_catalog_sandbox = (not manual) or (
                    not sandbox_off and not sandbox_ro and not sandbox_rw)
            else:
                catalog = None
                model = None
                rw_paths = []
                sandbox_ro, sandbox_rw = self._account_sandbox_paths(packet)
                inbox = self._resolve_inbox(
                    packet, cwd if cwd_present else None)
                sandbox_off = os.environ.get(
                    "SCOPEPILOT_WORKER_SANDBOX") == "off"
                use_catalog_sandbox = False
                env = None

            bwrap = None
            if not use_catalog_sandbox:
                bwrap = shutil.which("bwrap")
                if not bwrap and not sandbox_off:
                    raise RuntimeError(
                        "local sandbox: bwrap not found on PATH; set "
                        "SCOPEPILOT_WORKER_SANDBOX=off only as an audited "
                        "operator override")
                if sandbox_off:
                    self._record_sandbox_disabled(
                        packet,
                        "operator override" if bwrap else "bwrap not found")

            systemd_run = _resolve_host_binary("systemd-run")
            _resolve_host_binary("systemctl")
            cg_root = os.path.normpath(_CGROUP_ROOT)
            if not os.path.isdir(cg_root):
                raise RuntimeError(
                    f"local scope: cgroup root missing: {cg_root}")
            if (cg_root == "/sys/fs/cgroup"
                    and not os.path.exists(
                        os.path.join(cg_root, "cgroup.controllers"))):
                raise RuntimeError(
                    "local scope: cgroup v2 unified hierarchy required")

            controlled_roots = []
            if cwd_present:
                controlled_roots.append(os.path.realpath(cwd))
            if inbox:
                controlled_roots.append(os.path.realpath(inbox))
            controlled_roots.extend(os.path.realpath(p) for p in rw_paths)
            controlled_roots.extend(os.path.realpath(p) for p in sandbox_rw)
            validated_path = _validate_launcher_path(
                os.environ.get("PATH", "/usr/bin:/bin"), controlled_roots)

            packet_file = None
            if "{packet_file}" in launcher:
                if use_catalog_sandbox:
                    child_dir = os.path.join(inbox, "attempt")
                    _makedirs_durable(child_dir)
                    os.chmod(child_dir, 0o700)
                    packet_file = os.path.join(child_dir, "packet.json")
                    with open(packet_file, "w") as f:
                        f.write(json.dumps(
                            {"prompt": prompt, "packet": packet}))
                    os.chmod(packet_file, 0o600)
                else:
                    fd, packet_file = tempfile.mkstemp(
                        dir=inbox or os.path.dirname(self.state_path) or ".",
                        prefix="packet-", suffix=".json", text=True)
                    with os.fdopen(fd, "w") as f:
                        f.write(json.dumps(
                            {"prompt": prompt, "packet": packet}))

            if has_catalog:
                subs = {
                    "{packet}": prompt,
                    "{packet_file}": packet_file or "",
                    "{model}": model or "",
                }
                argv = [self._PLACEHOLDER_RE.sub(
                            lambda m: subs[m.group(0)], arg)
                        for arg in shlex.split(launcher)]
                if any("{model}" in arg or "{packet}" in arg
                       or "{packet_file}" in arg for arg in argv):
                    raise RuntimeError(
                        "local launcher still contains an unsubstituted "
                        "placeholder; refusing launch")
            else:
                argv = [
                    arg.replace("{packet}", prompt)
                       .replace("{packet_file}", packet_file or "")
                    for arg in shlex.split(launcher)]
            if not argv:
                raise RuntimeError("account has no launcher configured")

            # execvp failure must remain a proven non-spawn even though
            # bwrap/supervisor, not the launcher, is the spawned binary.
            # Resolve argv[0] HERE, in the coordinator and before either the
            # worker cwd or the sandbox is entered, then execute only that
            # validated absolute path. In particular a relative PATH entry
            # can never validate one executable and exec another below the
            # attempt worktree (M19-F3/T2).
            argv[0] = _resolve_launcher_executable(argv[0], validated_path)

            if use_catalog_sandbox:
                argv = sandbox.sandbox_argv(
                    cwd, inbox, env, extra_rw_paths=rw_paths,
                    extra_tools=(argv[0],),
                    catalog_account=not catalog.get("manual"),
                    die_with_parent=True,
                    network=packet.get(
                        "worker_network_isolation", "slirp4netns")) + argv
                child_home = env["HOME"]
                systemd_env = {
                    "PATH": validated_path,
                    "HOME": os.environ.get("HOME", "/tmp"),
                    "TERM": env.get("TERM", os.environ.get("TERM", "xterm")),
                    "SCOPEPILOT_PACKET": env["SCOPEPILOT_PACKET"],
                    "SCOPEPILOT_REPORT_PATH": report_path,
                }
            else:
                worker_base_env = {
                    "PATH": validated_path,
                    "HOME": os.environ.get("HOME", "/tmp"),
                    "TERM": os.environ.get("TERM", "xterm"),
                    "SCOPEPILOT_PACKET": (
                        env["SCOPEPILOT_PACKET"]
                        if env and "SCOPEPILOT_PACKET" in env
                        else json.dumps(packet)),
                    "SCOPEPILOT_REPORT_PATH": report_path,
                }
                network = packet.get("worker_network_isolation", "slirp4netns")
                if network != "shared" and sandbox_off:
                    raise RuntimeError(
                        "local runner: sandbox-off cannot satisfy isolated "
                        "worker network policy")
                if not sandbox_off:
                    argv = self._sandbox_argv(
                        bwrap=bwrap, cwd=cwd, cwd_present=cwd_present,
                        inbox=inbox, env=worker_base_env,
                        packet_file=packet_file,
                        sandbox_ro=sandbox_ro, sandbox_rw=sandbox_rw,
                        network=network) + argv
                child_home = worker_base_env["HOME"]
                systemd_env = dict(worker_base_env)
            for key in ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"):
                if key in os.environ:
                    systemd_env[key] = os.environ[key]
            # The diagnostic path is auxiliary capture evidence, not an
            # AC-S3/D-228 launch record. It is deliberately not created or
            # fsynced here: its availability must never move or become part
            # of the authoritative pre-spawn durability boundary. The
            # supervisor creates it best-effort and a failure reads back as
            # unavailable/unknown.
            diag_path = self.provider_diagnostic_path(attempt_id)
            log_fd = self._open_log(attempt_id)
            os.makedirs(attempt_dir, mode=0o700, exist_ok=True)
            os.chmod(attempt_dir, 0o700)
            proof_dir = os.path.join(self.data_dir, "local-exit")
            # Crash loss of this post-exit evidence is fail-closed ambiguity;
            # it does not need the pre-spawn directory fsync that durable
            # handles/intents require.
            os.makedirs(proof_dir, exist_ok=True)
            proof_path = os.path.join(proof_dir, f"{attempt_id}.json")
            try:
                os.unlink(proof_path)
            except FileNotFoundError:
                pass
            proof_nonce = secrets.token_hex(32)
            proof_r, proof_w = os.pipe()
            try:
                nonce_bytes = proof_nonce.encode()
                written = 0
                while written < len(nonce_bytes):
                    written += os.write(proof_w, nonce_bytes[written:])
            finally:
                os.close(proof_w)
            cancel_dir = os.path.join(self.data_dir, "local-cancel")
            os.makedirs(cancel_dir, exist_ok=True)
            try:
                os.chmod(cancel_dir, 0o700)
            except OSError:
                pass
            cancel_path = os.path.join(
                cancel_dir,
                f"{attempt_id}-{secrets.token_hex(16)}.cancel")
            launch_r, launch_w = os.pipe()
        except Exception:
            # every failure BEFORE the spawn call proves no child
            # exists — discharge the intent so probe may honestly
            # answer 'never'
            if proof_r is not None:
                try:
                    os.close(proof_r)
                except OSError:
                    pass
            for fd in (launch_r, launch_w):
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            if log_fd is not None:
                try:
                    os.close(log_fd)
                except OSError:
                    pass
            shutil.rmtree(attempt_dir, ignore_errors=True)
            self._intents.clear(attempt_id)
            raise
        sup_argv = [
            sys.executable, "-I", "-S", "-c",
            _LOCAL_SUPERVISOR_SCRIPT,
            json.dumps(cwd if cwd_present else None), proof_path,
            str(proof_r), str(launch_r), cancel_path,
            attempt_id, diag_path,
            json.dumps({"subs": list(_CLASS_SUBS), "child_home": child_home}),
            json.dumps(list(_LOCAL_CAPTURE_QUOTA_PATTERNS)),
            json.dumps(list(quota._AUTH_PATTERNS)),
            attempt_dir] + argv
        cmd = [
            systemd_run, "--user", "--scope", "--quiet",
            "--unit", scope_unit_arg, "--"] + sup_argv
        try:
            try:
                proc = subprocess.Popen(
                    cmd, env=systemd_env, stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=log_fd,
                    start_new_session=True, close_fds=True,
                    pass_fds=(proof_r, launch_r))
            finally:
                try:
                    os.close(proof_r)
                except OSError:
                    pass
                proof_r = None
        except OSError:
            # Popen's documented spawn-failure class (fork or exec
            # failure surfaces via the errpipe protocol) provably
            # leaves no child — non-spawn proven, intent discharged
            try:
                os.close(log_fd)
            except OSError:
                pass
            for fd in (launch_r, launch_w):
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            shutil.rmtree(attempt_dir, ignore_errors=True)
            self._intents.clear(attempt_id)
            raise
        except Exception:
            # AMBIGUOUS: a non-OSError from Popen does not prove no
            # child was spawned (a patched/wrapped Popen may raise
            # after fork). The durable intent stays so probe() answers
            # 'unknown' — a false 'never' would free the reservation
            # under a possibly-live child. A harder death (SIGKILL,
            # SystemExit) also leaves the intent as 'unknown' residue.
            try:
                os.close(log_fd)
            except OSError:
                pass
            for fd in (launch_r, launch_w):
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            raise
        try:
            os.close(log_fd)
        except OSError:
            pass

        proof_nonce_sha256 = hashlib.sha256(proof_nonce.encode()).hexdigest()
        try:
            scope_meta = self._await_scope_entry(
                proc, attempt_id, scope_unit,
                timeout=self.scope_start_timeout)
        except _ScopeNotCreatedError:
            for fd in (launch_r, launch_w):
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            shutil.rmtree(attempt_dir, ignore_errors=True)
            self._intents.clear(attempt_id)
            raise
        except Exception as e:
            partial = getattr(e, "partial_scope", None)
            if isinstance(partial, dict):
                try:
                    self._intents.write(
                        attempt_id, "local",
                        extra={
                            **partial, "pid": proc.pid,
                            "attempt_dir": attempt_dir,
                            "cancel_path": cancel_path,
                            "diagnostic_path": diag_path,
                            "exit_proof_path": proof_path,
                            "exit_proof_nonce_sha256": proof_nonce_sha256})
                except Exception:
                    pass
            for fd in (launch_r, launch_w):
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            raise

        # the supervisor is inside the transient cgroup scope and still
        # blocked at the pre-exec launch gate: durably record scope/cgroup
        # + pid identity in the intent BEFORE saving the handle and BEFORE
        # authorizing payload exec (D-228 / AC-C1).
        ident = _proc_identity(proc.pid)
        try:
            pgid = os.getpgid(proc.pid)
        except OSError:
            pgid = None
        try:
            sid = os.getsid(proc.pid)
        except OSError:
            sid = None
        self._intents.write(
            attempt_id, "local",
            extra={
                "pid": proc.pid,
                "proc_identity": list(ident) if ident else None,
                "pgid": pgid, "sid": sid,
                "account_id": packet.get("account_id"),
                "cwd": cwd if cwd_present else None,
                "inbox": inbox,
                "child_home": child_home,
                "attempt_dir": attempt_dir,
                "scope_unit": scope_meta["scope_unit"],
                "cgroup_path": scope_meta["cgroup_path"],
                "cgroup_inode": scope_meta["cgroup_inode"],
                "scope_invocation_id": scope_meta.get("scope_invocation_id"),
                "cancel_path": cancel_path,
                "diagnostic_path": diag_path,
                "exit_proof_path": proof_path,
                "exit_proof_nonce_sha256": proof_nonce_sha256})
        self._procs[handle] = proc
        with self._state_lock():
            state = self._load()
            if handle in state["handles"]:
                for fd in (launch_r, launch_w):
                    if fd is not None:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
                raise RuntimeError(
                    f"local scope reuse refused: {handle!r} appeared "
                    f"during launch")
            state["handles"][handle] = {
                "attempt_id": attempt_id,
                "account_id": packet.get("account_id"),
                "pid": proc.pid,
                "proc_identity": list(ident) if ident else None,
                "pgid": pgid, "sid": sid,
                "cwd": cwd if cwd_present else None,
                "inbox": inbox,
                "child_home": child_home,
                "attempt_dir": attempt_dir,
                "scope_unit": scope_meta["scope_unit"],
                "cgroup_path": scope_meta["cgroup_path"],
                "cgroup_inode": scope_meta["cgroup_inode"],
                "scope_invocation_id": scope_meta.get("scope_invocation_id"),
                "exit_proof_path": proof_path,
                "exit_proof_nonce_sha256": proof_nonce_sha256,
                "cancel_path": cancel_path,
                "diagnostic_path": diag_path,
                "launch_authorized": False,
                "status": "starting"}
            self._save(state)
            os.chmod(self.state_path, 0o600)
        self._intents.clear(attempt_id)         # durable handle exists
        try:
            try:
                self._authorize_launch(launch_w, cancel_path)
            finally:
                for fd in (launch_r, launch_w):
                    if fd is not None:
                        try:
                            os.close(fd)
                        except OSError:
                            pass
                launch_r = None
                launch_w = None
        except Exception:
            # The handle is durable, so this is NOT proven non-spawn from the
            # scheduler's perspective even though the launch gate prevents a
            # worker Popen. Leave the residue for cancel/probe to resolve.
            raise
        with self._state_lock():
            state = self._load()
            row = state["handles"].get(handle)
            if row is None:
                raise RuntimeError("local launch handle disappeared")
            if row.get("status") != "starting" or os.path.exists(cancel_path):
                raise RuntimeError(
                    "local launch cancelled before running transition")
            row["launch_authorized"] = True
            row["status"] = "running"
            self._save(state)
        return handle

    def _alive(self, handle_or_pid, h=None):
        if h is not None:
            return _handle_alive(self._procs, handle_or_pid, h)
        return _pid_alive(handle_or_pid)

    def _read_exit_code(self, handle, h):
        attempt_dir = h.get("attempt_dir")
        if attempt_dir:
            try:
                with open(os.path.join(attempt_dir, "exit_code")) as f:
                    return int(f.read().strip())
            except (OSError, ValueError):
                pass
        proc = self._procs.get(handle)
        if proc is not None:
            return proc.poll()
        return None

    @staticmethod
    def _pack_tree(members):
        return {str(pid): {
            "ppid": info["ppid"], "pgid": info["pgid"],
            "sid": info["sid"],
            "identity": list(info["identity"])}
            for pid, info in members.items()}

    @staticmethod
    def _unpack_tree(raw, *, incomplete=False, ambiguous=False, reasons=()):
        if raw is None:
            return None
        if not isinstance(raw, dict):
            raise ValueError("tree evidence is not an object")
        members = _TreeEvidence(
            incomplete=incomplete, ambiguous=ambiguous, reasons=reasons)
        for key, info in raw.items():
            ident = info.get("identity")
            if not isinstance(ident, (list, tuple)) or len(ident) != 2:
                raise ValueError("tree evidence identity is invalid")
            members[int(key)] = {
                "ppid": int(info["ppid"]), "pgid": int(info["pgid"]),
                "sid": int(info["sid"]), "identity": tuple(ident)}
        return members

    @staticmethod
    def _remember_tree(h, members):
        h["tree_members"] = LocalRunner._pack_tree(members)
        h["tree_incomplete"] = bool(getattr(members, "incomplete", False))
        h["tree_ambiguous"] = bool(getattr(members, "ambiguous", False))
        reasons = list(getattr(members, "reasons", ()))
        if reasons:
            h["tree_evidence_errors"] = reasons[-10:]
        else:
            h.pop("tree_evidence_errors", None)

    def _terminate_tree(self, members):
        """TERM then KILL a snapshotted tree, refreshing evidence while any
        recorded parent/group remains. Returns (verified_dead, evidence).
        Lack of a live member is never treated as death while the evidence
        is unreadable, incomplete or ambiguous.

        Evidence carrying a root_pid uses the stronger supervisor-
        containment protocol: the supervisor is the live subreaper anchor
        that prevents any descendant — including one in a new session —
        from being reparented outside the observable lineage. Non-root
        members are signalled first; the root itself is signalled only
        after two complete scans separated by tree_stable_grace both show
        no live non-root member. That stable empty scan is the causal
        termination proof: no live descendant remains that could fork, and
        any child racing an ancestor's death is still inside the live
        supervisor's subreaper lineage. The root is never sacrificed to
        make the scan LOOK empty (M19-F1/T4)."""
        members = _expand_process_tree(members)
        root_pid = getattr(members, "root_pid", None)
        if root_pid is not None:
            return self._terminate_tree_contained(members, root_pid)
        _validate_tree_pgids(members)
        for sig, grace in ((signal.SIGTERM, self.term_grace),
                           (signal.SIGKILL, self.kill_grace)):
            members = _expand_process_tree(members)
            state = _tree_evidence_state(members)
            if state == "dead":
                return True, members
            if state == "live":
                _signal_process_tree(members, sig)
            deadline = time.monotonic() + grace
            while time.monotonic() < deadline:
                members = _expand_process_tree(members)
                if _tree_evidence_state(members) == "dead":
                    return True, members
                time.sleep(self.tree_poll)
        members = _expand_process_tree(members)
        return _tree_evidence_state(members) == "dead", members

    def _terminate_tree_contained(self, members, root_pid):
        """Best-effort bounded termination monitor for a supervisor-contained
        tree. /proc evidence here is only a signaling aid and liveness
        observation; it is NEVER whole-tree death proof. The containment
        root is preserved rather than sacrificed: while it lives, its
        subreaper lineage contains even a separate-session child created in
        a scan/signal window. The caller may declare death only from the
        supervisor's nonce-bound waitpid/ECHILD proof plus verified root
        exit. True means the root exited while that proof was valid; scan
        emptiness and scan stability never contribute to the decision."""
        if root_pid not in members:
            return False, members
        started = time.monotonic()
        term_until = started + self.term_grace
        deadline = term_until + self.kill_grace
        while time.monotonic() < deadline:
            now = time.monotonic()
            sig = (signal.SIGTERM if now < term_until
                   else signal.SIGKILL)
            try:
                members = _expand_process_tree(members)
            except Exception:
                # Scanning is best effort in the contained protocol. The
                # supervisor performs the authoritative containment proof;
                # coordinator scan failure must not become either false
                # death evidence or a reason to signal unsafe processes.
                pass
            root_info = members.get(root_pid)
            if root_info is None:
                return False, members
            root_state = _owned_pid(root_pid, root_info.get("identity"))
            validator = getattr(members, "proof_validator", None)
            proof_valid = False
            if validator is not None:
                try:
                    proof_valid = validator() is not None
                except Exception:
                    proof_valid = False
            if root_state == "gone":
                # Root disappearance is sufficient ONLY when the supervisor's
                # nonce-bound ECHILD proof is already present. Without that
                # proof a descendant created in a scan/signal window may have
                # escaped the recorded ancestry, so this remains ambiguous.
                return proof_valid, members
            if root_state != "ours":
                return False, members
            try:
                _signal_process_tree(
                    members, sig, protect_pids={root_pid},
                    protected_pgids={root_info["pgid"]})
            except Exception:
                # Worker signaling is supplementary: the trusted supervisor
                # escalates TERM/KILL inside the containment boundary. Any
                # uncertainty is resolved only by its ECHILD proof or by
                # retaining quarantine.
                pass
            time.sleep(self.tree_poll)
        return False, members

    def _terminal_tree_death_verified(self, h):
        """Whether the persisted proof authoritatively terminalises this
        handle. A terminal marker in the handle is only a label: recovery
        must revalidate the nonce/pid-bound, explicitly versioned ECHILD
        (or pre-launch no-Popen) proof and the trusted root's death every
        time. Legacy scan-derived proofs and bare 'cancelled' rows do not
        satisfy this check."""
        pid = h.get("pid")
        ident = h.get("proc_identity")
        if not isinstance(pid, int) or not ident:
            return False
        if self._valid_exit_proof(h) is None:
            return False
        return _owned_pid(pid, ident) == "gone"

    def _tree_status(self, h):
        """Terminal status only from the recorded whole-tree evidence once
        cancellation evidence exists; before cancellation the supervisor's
        identity-guarded liveness is the live-process observation."""
        if self._terminal_tree_death_verified(h):
            return "exited"
        raw = h.get("tree_members")
        if raw is not None:
            try:
                members = self._unpack_tree(
                    raw,
                    incomplete=bool(h.get("tree_incomplete")),
                    ambiguous=bool(h.get("tree_ambiguous")),
                    reasons=h.get("tree_evidence_errors", ()))
                members = _expand_process_tree(members)
            except Exception:
                return "unknown"
            state = _tree_evidence_state(members)
            if state == "live":
                return "running"
            # Scan-derived death, including a persisted legacy
            # supervisor-empty/contained-empty marker, is never proof after
            # restart. Only the validated ECHILD/no-Popen proof above can
            # terminalise the row.
            return "unknown"
        if h.get("termination_unknown"):
            return "unknown"
        ident = h.get("proc_identity")
        if ident:
            verdict = _owned_pid(h["pid"], ident)
            if verdict == "ours":
                return "running"
            if verdict == "unverifiable":
                return "unknown"
            # New supervisors prove an empty descendant tree before natural
            # exit. Without that proof, a dead/missing root is ambiguity,
            # never evidence that descendants died — including legacy rows.
            return "unknown"
        state = _pid_state(h["pid"])
        if state == "alive":
            return "running"
        # Without a recorded boot/start identity there is no trustworthy
        # lineage evidence at all; even a confirmed-absent numeric pid is
        # not proof that the original worker's descendants are gone.
        return "unknown"

    def inspect(self, handle: str) -> dict:
        h = self._load()["handles"].get(handle)
        if not h:
            return {"status": "gone"}
        if _has_scope_identity(h):
            obs, info = _observe_scope_state(h)
            if obs == "live":
                status = "running"
            elif obs in ("empty", "gone"):
                if (h.get("attempt_dir")
                        and h.get("status") != "cancelled"
                        and not h.get("scope_exit_proof")
                        and self._read_exit_code(handle, h) is None):
                    out = {
                        "status": "unknown",
                        "pid": h.get("pid"),
                        "provisional": True,
                        "reason": "scope empty or gone; exit code not yet available",
                    }
                    if h.get("scope_unit") is not None:
                        out["scope_unit"] = h.get("scope_unit")
                    if h.get("cgroup_path") is not None:
                        out["cgroup_path"] = h.get("cgroup_path")
                    if h.get("diagnostic_path") is not None:
                        out["diagnostic_path"] = h.get("diagnostic_path")
                    return out
                status = "exited"
            else:
                status = "unknown"
            out = {"status": status, "pid": h.get("pid")}
            if status == "unknown":
                out["reason"] = info.get("reason") or "scope observation ambiguous"
                if info.get("provisional") is True:
                    out["provisional"] = True
            if h.get("scope_unit") is not None:
                out["scope_unit"] = h.get("scope_unit")
            if h.get("cgroup_path") is not None:
                out["cgroup_path"] = h.get("cgroup_path")
            if h.get("diagnostic_path") is not None:
                out["diagnostic_path"] = h.get("diagnostic_path")
            return out
        if (h.get("attempt_dir")
                and not any(k in h for k in (
                    "exit_proof_path", "tree_members",
                    "tree_exit_proof", "termination_unknown"))):
            if h.get("status") == "cancelled":
                return {"status": "exited", "pid": h.get("pid")}
            if self._alive(handle, h):
                return {"status": "running", "pid": h.get("pid")}
            if self._read_exit_code(handle, h) is None:
                return {
                    "status": "unknown",
                    "pid": h.get("pid"),
                    "provisional": True,
                    "reason": "exit code not yet available",
                }
            return {"status": "exited", "pid": h.get("pid")}
        # Legacy pre-cgroup row: even a persisted 'cancelled' terminal
        # marker is revalidated after restart via M19-F5 rules.
        status = self._tree_status(h)
        out = {"status": status, "pid": h["pid"]}
        if status == "unknown":
            out["reason"] = "legacy process tree termination cannot be verified"
        if h.get("diagnostic_path") is not None:
            out["diagnostic_path"] = h.get("diagnostic_path")
        return out

    def send_answer(self, handle: str, decision: str) -> None:
        with self._state_lock():
            state = self._load()
            state["handles"].setdefault(handle, {})["last_answer"] = decision
            self._save(state)

    def _exit_proof_tree(self, h):
        """Supervisor-written descendant evidence, bound to the handle's
        pid and per-launch nonce. Invalid/absent proof is ambiguity, never
        evidence of death."""
        path = h.get("exit_proof_path")
        nonce_hash = h.get("exit_proof_nonce_sha256")
        if not path or not nonce_hash:
            return None
        try:
            with open(path) as f:
                proof = json.load(f)
        except (OSError, json.JSONDecodeError):
            return None
        if (not isinstance(proof, dict) or proof.get("complete") is not True
                or proof.get("pid") != h.get("pid")):
            return None
        nonce = proof.get("nonce")
        if (not isinstance(nonce, str)
                or hashlib.sha256(nonce.encode()).hexdigest() != nonce_hash):
            return None
        try:
            # Only an empty tree is trustworthy post-exit evidence: the
            # supervisor writes it after authoritative wait/ECHILD lineage
            # proof while it was still live (or proves no worker Popen ever
            # occurred). The evidence version is mandatory for every row.
            # Pre-protocol proofs have no version because they were derived
            # from repeated /proc scans; those scans could miss a child
            # created in a scan/signal window, so compatibility must fail
            # closed rather than treat them as whole-tree death. A non-empty
            # post-exit snapshot can never prove that no descendant forked
            # after the snapshot.
            evidence = proof.get("evidence")
            valid_evidence = {"subreaper-wait-echild-v1",
                              "prelaunch-no-popen-v1"}
            if evidence not in valid_evidence:
                return None
            if proof.get("members") != {}:
                return None
            return self._unpack_tree(proof.get("members"))
        except (KeyError, TypeError, ValueError):
            return None

    def _valid_exit_proof(self, h):
        """The supervisor's empty-tree proof object, or None. Empty evidence
        is false-y, so callers must use this helper rather than a truthiness
        test on _exit_proof_tree alone."""
        proof = self._exit_proof_tree(h)
        return proof if proof is not None and not proof else None

    def _authoritative_exit_proven(self, h, pid, ident):
        """Validate the supervisor's nonce/pid-bound ECHILD proof and then
        prove the trusted root itself exited. The proof is generated only
        after waitpid(-1) reports ECHILD under PR_SET_CHILD_SUBREAPER, which
        is kernel-authoritative containment evidence rather than a /proc
        ancestry reconstruction. Once that proof exists no worker descendant
        remains; if the root is slow to exit, killing that trusted root is
        safe and still requires its identity guard."""
        proof = self._valid_exit_proof(h)
        if proof is None:
            return False
        deadline = time.monotonic() + self.kill_grace
        kill_at = time.monotonic() + min(0.20, self.kill_grace / 2)
        while time.monotonic() < deadline:
            verdict = _owned_pid(pid, ident)
            if verdict == "gone":
                return True
            if verdict != "ours":
                return False
            if time.monotonic() >= kill_at:
                try:
                    _signal_identity_pid(pid, ident, signal.SIGKILL)
                except RuntimeError:
                    return False
            time.sleep(self.tree_poll)
        return False

    @staticmethod
    def _diagnostic_tree_snapshot(h):
        """Diagnostic-only /proc snapshot. Never authoritative for death proof,
        and errors never fail or delay cancellation (D-228)."""
        pid = h.get("pid")
        ident = h.get("proc_identity")
        if not isinstance(pid, int) or not ident:
            return None
        try:
            members = _snapshot_process_tree(pid, ident)
            return {} if members is None else members
        except Exception:
            return None

    def _reap_handle_proc(self, handle):
        proc = self._procs.get(handle)
        if proc is None:
            return
        try:
            if proc.poll() is None:
                proc.wait(timeout=0.5)
        except Exception:
            pass
        if proc.poll() is not None:
            self._procs.pop(handle, None)

    def _await_unit_unload(self, h, obs, info, *, max_wait=0.3):
        deadline = time.monotonic() + max_wait
        while (obs == "empty"
               and info.get("active_state") == "deactivating"
               and time.monotonic() < deadline):
            time.sleep(min(self.tree_poll, 0.01))
            obs, info = _observe_scope_state(h)
        return obs, info

    def _save_scoped_outcome(self, handle, h, *, status, proof=None,
                             error=None, diag_members=None,
                             from_intent=False):
        attempt_id = h.get("attempt_id")
        if from_intent and status == "unknown":
            # Keep IntentStore residue instead of publishing a synthetic
            # handle on unresolved intent recovery so probe() stays 'unknown'.
            return
        with self._state_lock():
            state = self._load()
            target = dict(h) if from_intent else state["handles"].get(handle)
            if target is None:
                return
            if diag_members is not None:
                self._remember_tree(target, diag_members)
            target["status"] = status
            if proof is not None:
                target["scope_exit_proof"] = proof
                target["tree_exit_proof"] = proof
                target.pop("termination_unknown", None)
                target.pop("scope_termination_error", None)
            elif status == "unknown":
                target["termination_unknown"] = True
                if error:
                    target["scope_termination_error"] = error
            else:
                target.pop("termination_unknown", None)
            state["handles"][handle] = target
            self._save(state)
        if from_intent and status == "cancelled" and attempt_id:
            self._intents.clear(attempt_id)

    def _cancel_scoped_handle(self, handle: str, h: dict, *,
                              from_intent: bool = False) -> None:
        diag_members = self._diagnostic_tree_snapshot(h)
        try:
            unit, cg_fs = _validate_bound_scope_record(h)
        except (ValueError, RuntimeError) as e:
            self._save_scoped_outcome(
                handle, h, status="unknown", error=str(e),
                diag_members=diag_members, from_intent=from_intent)
            raise RuntimeError(f"local cancel: {e}") from e

        obs, info = _observe_scope_state(h)
        if obs in ("empty", "gone"):
            obs, info = self._await_unit_unload(h, obs, info)
            if obs in ("empty", "gone"):
                proof = ("cgroup-procs-empty-v1" if obs == "empty"
                         else "systemd-unit-gone-v1")
                self._save_scoped_outcome(
                    handle, h, status="cancelled", proof=proof,
                    diag_members=diag_members, from_intent=from_intent)
                self._reap_handle_proc(handle)
                return

        if obs == "ambiguous" and info.get("identity_mismatch"):
            reason = info.get("reason") or "scope identity mismatch"
            self._save_scoped_outcome(
                handle, h, status="unknown", error=reason,
                diag_members=diag_members, from_intent=from_intent)
            raise RuntimeError(
                f"local cancel: scope termination unverified: {reason}")

        if not from_intent:
            self._save_scoped_outcome(
                handle, h, status="cancelling", diag_members=diag_members)

        cancel_err = None
        try:
            self._write_cancel_request(h.get("cancel_path"))
        except Exception as e:
            cancel_err = str(e)

        deadline = time.monotonic() + self.scope_kill_timeout
        last_kill = 0.0
        last_kill_err = None
        last_obs_err = None
        expected_inode = h.get("cgroup_inode")
        while True:
            now = time.monotonic()
            if now - last_kill >= 0.1 or last_kill == 0.0:
                killed_primary = False
                if cg_fs is not None:
                    try:
                        _write_cgroup_kill(
                            cg_fs, expected_inode=expected_inode)
                        killed_primary = True
                    except (OSError, RuntimeError) as e:
                        last_kill_err = str(e)
                if not killed_primary:
                    ok_kill, err_kill = _systemd_kill_unit(
                        unit, sig="SIGKILL")
                    if not ok_kill:
                        last_kill_err = err_kill
                last_kill = now
            obs, info = _observe_scope_state(h)
            if obs in ("empty", "gone"):
                obs, info = self._await_unit_unload(h, obs, info)
                if obs in ("empty", "gone"):
                    proof = ("cgroup-procs-empty-v1" if obs == "empty"
                             else "systemd-unit-gone-v1")
                    self._save_scoped_outcome(
                        handle, h, status="cancelled", proof=proof,
                        diag_members=diag_members, from_intent=from_intent)
                    self._reap_handle_proc(handle)
                    return
            if obs == "ambiguous":
                last_obs_err = info.get("reason")
                if info.get("identity_mismatch"):
                    break
            if time.monotonic() >= deadline:
                break
            time.sleep(self.tree_poll)

        reason = (last_obs_err or last_kill_err or cancel_err
                  or "scope did not become empty or gone within bounded wait")
        self._save_scoped_outcome(
            handle, h, status="unknown", error=reason,
            diag_members=diag_members, from_intent=from_intent)
        raise RuntimeError(
            f"local cancel: scope termination unverified: {reason}")

    def _cancel_legacy_handle(self, handle: str, state: dict, h: dict) -> None:
        if (h.get("status") == "cancelled"
                and self._terminal_tree_death_verified(h)):
            return
        # A persisted pre-protocol 'cancelled' row is not terminal proof:
        # fall through and require the modern proof protocol again. If that
        # evidence is absent the failure path below marks the row unknown
        # instead of preserving a vulnerable terminal marker as authority.
        pid = h.get("pid")
        ident = h.get("proc_identity")
        if not isinstance(pid, int) or not ident:
            h["status"] = "unknown"
            h["termination_unknown"] = True
            self._save(state)
            raise RuntimeError(
                "local cancel: missing pid identity evidence; "
                "could not verify termination")

        members = None
        dead = False
        try:
            # A worker that already exited may have left a valid supervisor
            # proof. Even then the trusted root itself must be observed gone
            # before cancellation is terminal evidence.
            maybe_proof = self._valid_exit_proof(h)
            if maybe_proof is not None:
                members = maybe_proof
                dead = self._authoritative_exit_proven(h, pid, ident)
                if dead:
                    h["tree_exit_proof"] = "supervisor-subreaper-echild-v1"

            if not dead:
                if h.get("tree_members") is not None:
                    members = self._unpack_tree(
                        h.get("tree_members"),
                        incomplete=bool(h.get("tree_incomplete")),
                        ambiguous=bool(h.get("tree_ambiguous")),
                        reasons=h.get("tree_evidence_errors", ()))
                    members = _with_tree_root(members, pid)
                    try:
                        members = _expand_process_tree(members)
                    except Exception:
                        # Preserve prior evidence for diagnostics; the scan
                        # is not the authority for the contained protocol.
                        pass
                if members is None or not members:
                    scanned = _snapshot_process_tree(pid, ident)
                    if scanned is not None and scanned:
                        members = scanned
                if members is None or not members:
                    # A bare empty/absent scan is never evidence. Only the
                    # nonce-bound supervisor ECHILD proof can terminalise an
                    # already-exited root.
                    proof = self._valid_exit_proof(h)
                    if proof is not None:
                        members = proof
                        dead = self._authoritative_exit_proven(h, pid, ident)
                        if dead:
                            h["tree_exit_proof"] = (
                                "supervisor-subreaper-echild-v1")
                    if not dead:
                        raise RuntimeError(
                            "supervisor identity/tree evidence ambiguous")
                else:
                    members = _with_tree_root(members, pid)
                    members.proof_validator = (
                        lambda: self._valid_exit_proof(h))
                    self._remember_tree(h, members)
                    h["status"] = "cancelling"
                    h.pop("termination_unknown", None)
                    self._save(state)

                    # Coordinator-visible startup/termination protocol: the
                    # marker prevents a not-yet-authorized worker Popen, and
                    # the identity-guarded SIGTERM asks the trusted supervisor
                    # to terminate an already-authorized tree. If either side
                    # of that race is lost, release still requires the
                    # subreaper ECHILD proof below.
                    cancel_marker_error = None
                    try:
                        self._write_cancel_request(h.get("cancel_path"))
                    except Exception as e:
                        cancel_marker_error = e
                    try:
                        if _owned_pid(pid, ident) == "ours":
                            _signal_identity_pid(pid, ident, signal.SIGTERM)
                    except Exception as e:
                        if cancel_marker_error is None:
                            cancel_marker_error = e

                    termination_error = None
                    try:
                        # Best-effort bounded monitoring/signaling. Its scan
                        # result is deliberately not authoritative; the proof
                        # validation after it is the security decision.
                        self._terminate_tree(members)
                    except Exception as e:
                        termination_error = e
                    dead = self._authoritative_exit_proven(h, pid, ident)
                    if dead:
                        h["tree_exit_proof"] = (
                            "supervisor-subreaper-echild-v1")
                    elif termination_error is not None:
                        raise RuntimeError(
                            f"bounded wait: {termination_error}")
                    elif cancel_marker_error is not None:
                        raise RuntimeError(
                            f"bounded wait: cancellation protocol "
                            f"unavailable: {cancel_marker_error}")
        except Exception as e:
            if members is not None:
                try:
                    self._remember_tree(h, members)
                except Exception:
                    pass
            h["status"] = "unknown"
            h["termination_unknown"] = True
            self._save(state)
            raise RuntimeError(
                f"local cancel: process tree termination unverified: {e}"
            ) from e

        self._remember_tree(h, members)
        if not dead:
            h["status"] = "unknown"
            h["termination_unknown"] = True
            self._save(state)
            raise RuntimeError(
                "local cancel: process tree did not exit within the "
                "bounded wait")
        h["status"] = "cancelled"
        h.pop("termination_unknown", None)
        self._save(state)

    def cancel(self, handle: str) -> None:
        state = self._load()
        h = state["handles"].get(handle)
        from_intent = False
        if not h:
            if isinstance(handle, str) and handle.startswith("local-"):
                attempt_id = handle[len("local-"):]
                try:
                    intent = self._intents.read(attempt_id)
                except (OSError, ValueError) as e:
                    raise RuntimeError(
                        f"local cancel: intent evidence unreadable: {e}"
                    ) from e
                if intent is not None:
                    h = dict(intent)
                    h.setdefault("attempt_id", attempt_id)
                    from_intent = True
            if not h:
                return
        if _has_scope_identity(h):
            self._cancel_scoped_handle(handle, h, from_intent=from_intent)
            return
        if from_intent:
            raise RuntimeError(
                "local cancel: pre-scope intent cannot prove termination")
        self._cancel_legacy_handle(handle, state, h)

    @staticmethod
    def _read_worker_report(h):
        """Read only the fixed report path inside the attempt inbox."""
        inbox = h.get("inbox")
        if not isinstance(inbox, str) or not inbox:
            return None, "missing"
        path = os.path.join(os.path.realpath(inbox), "worker-report.json")
        return outputs.read_worker_report(path)

    def collect(self, handle: str) -> dict:
        h = self._load()["handles"].get(handle)
        if not h:
            return {"outcome": "unknown", "handle": handle, "status": "gone"}
        diag_path = h.get("diagnostic_path")
        info = self.inspect(handle)

        def _with_diag(res: dict) -> dict:
            if diag_path is not None:
                res["diagnostic_path"] = diag_path
            return res

        status = info["status"]
        if status == "running":
            return _with_diag({
                "outcome": "unknown",
                "handle": handle,
                "status": "running",
                "pid": h.get("pid"),
            })

        rc = self._read_exit_code(handle, h)
        exit_signal = None
        if isinstance(rc, int) and not isinstance(rc, bool) and rc < 0:
            try:
                exit_signal = signal.Signals(-rc).name
            except ValueError:
                exit_signal = f"SIG{-rc}"

        if status == "unknown":
            out = {
                "outcome": "unknown",
                "handle": handle,
                "status": "unknown",
                "pid": h.get("pid"),
            }
            if (info.get("provisional")
                    or (h.get("attempt_dir") and rc is None)):
                out["provisional"] = True
                out["exit_code"] = None
                out["exit_signal"] = None
                out["unknown_reasons"] = {
                    "exit_code": "missing_exit_code",
                    "exit_signal": "missing_exit_code",
                }
            return _with_diag(out)

        if h.get("status") == "cancelled":
            if not h.get("attempt_dir") and rc is None:
                return _with_diag({
                    "outcome": "completed",
                    "handle": handle,
                    "status": "exited",
                    "pid": h.get("pid"),
                })
            exit_code = (
                rc if isinstance(rc, int) and not isinstance(rc, bool)
                and rc >= 0 else None)
            return _with_diag({
                "outcome": "permanent_failure",
                "handle": handle,
                "status": "cancelled",
                "pid": h.get("pid"),
                "exit_code": exit_code,
                "exit_signal": exit_signal,
            })

        if rc is None:
            if not h.get("attempt_dir"):
                return _with_diag({
                    "outcome": "completed",
                    "handle": handle,
                    "status": "exited",
                    "pid": h.get("pid"),
                })
            return _with_diag({
                "outcome": "unknown",
                "handle": handle,
                "status": "unknown",
                "provisional": True,
                "pid": h.get("pid"),
                "exit_code": None,
                "exit_signal": None,
                "unknown_reasons": {
                    "exit_code": "missing_exit_code",
                    "exit_signal": "missing_exit_code",
                },
            })

        outcome = "completed" if rc == 0 else "unknown"
        report_text, report_error = self._read_worker_report(h)
        out = {
            "outcome": outcome,
            "handle": handle,
            "status": "exited",
            "pid": h.get("pid"),
            "exit_code": rc,
            "exit_signal": exit_signal,
            "output": report_text,
        }
        if report_error is not None:
            out["report_error"] = report_error.split(":", 1)[0]
        if rc == 0:
            # Fixed coordinator-generated channel evidence, never worker
            # stdout or bytes read from the worker log.
            out["log"] = outputs.worker_report_channel_log(report_error)
        return _with_diag(out)

    def probe(self, attempt_id: str) -> str:
        """Reconciliation evidence: 'launched', 'never' or 'unknown'.
        The durable handle outranks even a stale surviving intent; an
        intent without a handle is 'unknown' — never 'never' (AC-S3)."""
        return _probe_with_intents(self, attempt_id)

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
_ENV_PROTECTED = {"PATH", "HOME", "TERM", "LANG", "SCOPEPILOT_PACKET",
                "SCOPEPILOT_REPORT_PATH"}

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


def _sanitize_err_line(
    line, *, child_home=None, home=None, line_truncated=False
):
    """One provider stderr line -> what may persist in stderr.log."""
    effective_home = (
        child_home if child_home is not None
        else (home if home is not None else "")
    )
    return _closed_stderr_sanitize(
        line, _CLASS_SUBS, home=effective_home,
        line_bytes=LOCAL_PROVIDER_DIAG_LINE_CHARS,
        line_truncated=line_truncated)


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
    f.flush()
    os.fsync(f.fileno())
os.replace(tmp, os.path.join(attempt_dir, "exit_code"))
try:
    dfd = os.open(attempt_dir, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
except OSError:
    pass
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
                _makedirs_durable(cap)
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
        intent_path = os.path.join(attempt_dir, "launching")
        for d in (self.profile_dir, account_dir, profile_home,
                  attempts_dir, attempt_dir):
            _makedirs_durable(d)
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
                _makedirs_durable(d)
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
            argv = self._sandboxed(
                cwd, inbox, env, child_argv,
                network=packet.get("worker_network_isolation", "slirp4netns"))

            # AC-S3: durable, fsynced start-intent BEFORE the spawn —
            # probe() treats a surviving attempt dir as ambiguous
            # evidence and can never report 'never' for it (INTEG-F4)
            self._write_durable(
                intent_path,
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
        except Exception:
            # every failure BEFORE the spawn call proves no supervisor
            # exists — no attempt dir may survive to look like a live
            # launch to probe()
            shutil.rmtree(attempt_dir, ignore_errors=True)
            raise
        try:
            with open(sup_err, "ab") as sef:
                proc = subprocess.Popen(
                    sup, stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=sef,
                    start_new_session=True, close_fds=True)
        except OSError:
            # Popen's documented spawn-failure class (fork/exec failure
            # via the errpipe protocol) provably leaves no supervisor —
            # non-spawn proven, the residue may be dropped
            shutil.rmtree(attempt_dir, ignore_errors=True)
            raise
        except Exception:
            # AMBIGUOUS: a non-OSError from Popen does not prove the
            # supervisor was never spawned (a patched/wrapped Popen may
            # raise after fork). Keep the durable intent and attempt
            # dir so probe() answers 'unknown' and the reservation is
            # held — never 'never' under a possibly-live child.
            raise

        handle = f"acpx-{attempt_id}"
        self._procs[handle] = proc
        ident = _proc_identity(proc.pid)
        # AC-S3: the supervisor exists — re-bind the durable intent with
        # its pid/identity so residue from a crash before the durable
        # handle identifies the orphan for follow-up verification
        self._write_durable(
            intent_path,
            json.dumps({"attempt_id": attempt_id,
                        "account_id": account_id,
                        "session": session, "cwd": cwd,
                        "inbox": inbox, "pid": proc.pid,
                        "proc_identity": list(ident) if ident else None}))
        with self._state_lock():
            state = self._load()
            state["handles"][handle] = {
                "attempt_id": attempt_id, "account_id": account_id,
                "pid": proc.pid,
                "proc_identity": list(ident) if ident else None,
                "session": session, "cwd": cwd, "home": home,
                "worker_network_isolation": packet.get(
                    "worker_network_isolation", "slirp4netns"),
                "profile_home": profile_home,
                "inbox": inbox, "child_dir": child_dir,
                "capture_host": cap_host or None,
                "attempt_dir": attempt_dir, "log_path": log_path,
                "err_path": err_path, "candidate_ref": cref,
                "status": "running"}
            self._save(state)
            os.chmod(self.state_path, 0o600)
        # the durable handle exists: discharge the start-intent (AC-S3).
        # Best effort — a stale intent can never mask the handle since
        # probe() checks handles first.
        try:
            os.unlink(intent_path)
            _fsync_dir(attempt_dir)
        except OSError:
            pass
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
             h["session"], "-f", answer_file],
            network=h.get("worker_network_isolation", "slirp4netns"))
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
                    err.write(_sanitize_err_line(line, child_home=h["home"]) + "\n")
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
                             h["session"]],
                            network=h.get(
                                "worker_network_isolation", "slirp4netns")),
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
        log_path = h.get("log_path")
        err_path = h.get("err_path")
        if self._alive(handle, h):
            stats = _output_log_stats(log_path, err_path)
            tails = _output_log_tails(log_path, err_path)
            out = {"outcome": "unknown", "handle": handle,
                   "status": "running", "pid": h.get("pid"),
                   "exit_code": None, "exit_signal": None,
                   **stats, **tails}
            reasons = _stats_unknown_reasons(stats)
            if reasons:
                out["unknown_reasons"] = reasons
            return out
        proc = self._procs.get(handle)
        rc = proc.poll() if proc is not None else None
        # the supervisor durably recorded the child's exit code — a
        # reconstructed runner after coordinator death recovers it here
        # instead of classifying on rc=None (F1)
        if rc is None:
            attempt_dir = h.get("attempt_dir")
            if attempt_dir:
                try:
                    with open(os.path.join(attempt_dir, "exit_code")) as f:
                        rc = int(f.read().strip())
                except (OSError, ValueError):
                    rc = None
        # provider output was sanitized by the supervisor before it
        # ever reached these files; classify on the recovered evidence
        stats = _output_log_stats(log_path, err_path)
        tails = _output_log_tails(log_path, err_path)
        reasons = _stats_unknown_reasons(stats)
        exit_signal = None
        if isinstance(rc, int) and not isinstance(rc, bool) and rc < 0:
            try:
                exit_signal = signal.Signals(-rc).name
            except ValueError:
                exit_signal = f"SIG{-rc}"
        if h.get("status") == "cancelled":
            exit_code = (
                rc if isinstance(rc, int) and not isinstance(rc, bool)
                and rc >= 0 else None)
            out = {"outcome": "permanent_failure", "handle": handle,
                   "status": "cancelled", "pid": h.get("pid"),
                   "exit_code": exit_code, "exit_signal": exit_signal,
                   **stats, **tails}
            if reasons:
                out["unknown_reasons"] = reasons
            return out
        events, malformed = self._read_events(log_path)
        outcome, detail = _classify_events(
            events, malformed, exit_code=rc if rc is not None else -1)
        out = {"outcome": outcome, "handle": handle, "status": "exited",
               "pid": h.get("pid"), "exit_code": rc,
               "exit_signal": exit_signal,
               "events": len(events), "malformed_events": malformed,
               "detail": detail, **stats, **tails}
        if reasons:
            out["unknown_reasons"] = reasons
        return out

    def probe(self, attempt_id: str) -> str:
        """Reconciliation evidence: 'launched', 'never' or 'unknown'.
        A handle record proves a launch; an attempt dir left on disk by
        a start that died after spawn (or before handles.json could be
        saved) is ambiguous evidence — 'unknown', never 'never'
        (INTEG-F4). The residue is sampled on BOTH sides of the handle
        read and the pair re-sampled once when they disagree, so a
        start that published its durable handle and removed its
        attempt dir between the samples cannot produce a false 'never'
        (AC-S3)."""
        verdict = None
        residue1 = residue2 = False
        for _ in range(2):
            residue1 = bool(glob.glob(os.path.join(
                self.profile_dir, "*", "attempts", attempt_id)))
            for h in self._load()["handles"].values():
                if h.get("attempt_id") == attempt_id:
                    verdict = ("launched" if h.get("status") in
                               ("running", "exited", "cancelled")
                               else "unknown")
                    break
            else:
                verdict = None
            residue2 = bool(glob.glob(os.path.join(
                self.profile_dir, "*", "attempts", attempt_id)))
            if verdict or residue1 == residue2:
                break
        if verdict:
            return verdict
        if residue1 or residue2:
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
        _makedirs_durable(self.profile_dir)
        with open(self._lock_path, "a") as f:
            os.chmod(self._lock_path, 0o600)
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)

    def _alive(self, handle, h):
        return _handle_alive(self._procs, handle, h)

    def _terminate_pid(self, pid, identity=None) -> bool:
        """SIGTERM → grace → SIGKILL → verify. Signals only while the
        live pid still matches the recorded (boot_id, starttime); a pid
        that cannot be proven ours is never signalled. Returns True iff
        the original child is dead."""
        return _terminate_owned_pid(pid, identity, self.term_grace)

    def _resolve_inbox(self, packet, cwd, attempt_dir, attempt_id):
        """The attempt's rw inbox (§7.2): packet['inbox'] when given,
        else the conventional <data>/inbox/<attempt>.git, else a fresh
        per-attempt dir. The checkout is worker-writable, so its remote
        configuration is never evidence and host Git is never invoked in
        it here. Always returns an existing realpath directory."""
        inbox = packet.get("inbox")
        if not inbox:
            candidate = os.path.realpath(os.path.join(
                os.path.dirname(cwd), os.pardir, "inbox",
                f"{attempt_id}.git"))
            inbox = (candidate if os.path.isdir(candidate)
                     else os.path.join(attempt_dir, "inbox"))
        _makedirs_durable(inbox)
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

    def _sandboxed(self, cwd, inbox, env, child_argv, *, network="shared"):
        """sandbox_argv(worktree, inbox, env) + child_argv (D-12).
        With a custom acpx_path (test doubles), its directory is
        temporarily put first on the coordinator PATH so the pinned-
        toolchain resolution binds that dir read-only inside the
        sandbox — the only way a test acpx outside the trusted roots
        can exist within the namespace."""
        if not self.acpx_path:
            return sandbox.sandbox_argv(
                cwd, inbox, env, network=network) + child_argv
        bind_dir = os.path.dirname(os.path.realpath(self.acpx_path))
        with _PATH_LOCK:
            old_path = os.environ.get("PATH")
            os.environ["PATH"] = (bind_dir + os.pathsep
                                  + (old_path or ""))
            try:
                return (sandbox.sandbox_argv(cwd, inbox, env, network=network)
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
        if not path:
            return events, malformed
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
        except OSError:
            pass
        return events, malformed

    _load = FakeRunner._load
    _save = FakeRunner._save
    _write_durable = staticmethod(_write_durable)


RUNNERS = {"fake": FakeRunner, "acpx": AcpxRunner, "local": LocalRunner}
