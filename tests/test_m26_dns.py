"""M26-DNS: re-expose only a regular resolved resolv.conf target hidden by
runtime socket masks, without re-opening host runtime directories or sockets.

AC-N1: _sandbox_argv resolves /etc/resolv.conf and, only when its realpath is
a regular file inside a tmpfs-masked runtime directory, binds that one file
back after the mask and before the read-only remount.
AC-N2: unit coverage for symlink/plain/missing/non-file targets and ordering;
real bwrap coverage proves cat /etc/resolv.conf works while /run/systemd stays
empty except for the re-exposed resolve file and its parent directory.
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys

import pytest

from scopepilot.runners import LocalRunner

_RUNTIME_MASKS = ("/run/user", "/run/dbus", "/run/systemd")
_MASKED_RESOLV = "/run/systemd/resolve/stub-resolv.conf"
_WORKER_PYTHON = (
    "/usr/bin/python3"
    if os.path.exists("/usr/bin/python3")
    else sys.executable
)


def _sandbox_dirs(tmp_path):
    home = tmp_path / "home"
    cwd = tmp_path / "wd"
    inbox = tmp_path / "inbox.git"
    for directory in (home, cwd, inbox):
        directory.mkdir(parents=True)
    return home, cwd, inbox


def _argv_for(tmp_path):
    runner = LocalRunner(str(tmp_path / "local.json"))
    return runner._sandbox_argv(
        bwrap=shutil.which("bwrap") or "/usr/bin/bwrap",
        cwd=str(tmp_path / "wd"), cwd_present=True,
        inbox=str(tmp_path / "inbox.git"),
        env={"HOME": str(tmp_path / "home")}, packet_file=None,
        sandbox_ro=[], sandbox_rw=[],
    )


def _pair_indices(argv, option, value):
    return [
        index for index in range(len(argv) - 1)
        if argv[index] == option and argv[index + 1] == value
    ]


def _triple_indices(argv, triple):
    return [
        index for index in range(len(argv) - 2)
        if argv[index:index + 3] == triple
    ]


def _patch_virtual_resolv(monkeypatch, state):
    """Control only the resolv.conf lookup; runtime masks are all present."""
    real_isdir = os.path.isdir
    real_isfile = os.path.isfile
    real_exists = os.path.exists
    real_realpath = os.path.realpath
    masks = frozenset(_RUNTIME_MASKS)

    def isdir(path):
        if path in masks:
            return True
        if path == state["target"]:
            return state["kind"] == "directory"
        return real_isdir(path)

    def isfile(path):
        if path == state["target"]:
            return state["kind"] == "file"
        return real_isfile(path)

    def exists(path):
        if path == state["target"]:
            return state["kind"] != "missing"
        return real_exists(path)

    def realpath(path):
        if path == "/etc/resolv.conf":
            state.setdefault("realpath_calls", []).append(path)
            return state["target"]
        return real_realpath(path)

    monkeypatch.setattr(os.path, "isdir", isdir)
    monkeypatch.setattr(os.path, "isfile", isfile)
    monkeypatch.setattr(os.path, "exists", exists)
    monkeypatch.setattr(os.path, "realpath", realpath)


@pytest.mark.unit
def test_ac_n1_unit_symlink_in_mask_adds_one_file_ro_bind_in_order(
        tmp_path, monkeypatch):
    """AC-N1/AC-N2: a symlinked systemd-resolved target is re-exposed once,
    as a file bind after the tmpfs mask and before that mask's remount-ro."""
    _sandbox_dirs(tmp_path)
    state = {"target": _MASKED_RESOLV, "kind": "file"}
    _patch_virtual_resolv(monkeypatch, state)

    argv = _argv_for(tmp_path)
    assert "/etc/resolv.conf" in state.get("realpath_calls", [])
    end = argv.index("--")
    binds = _triple_indices(
        argv, ["--ro-bind", _MASKED_RESOLV, _MASKED_RESOLV])
    assert len(binds) == 1
    assert not _triple_indices(
        argv, ["--bind", _MASKED_RESOLV, _MASKED_RESOLV])

    tmpfs_at = _pair_indices(argv, "--tmpfs", "/run/systemd")
    remount_at = _pair_indices(argv, "--remount-ro", "/run/systemd")
    assert len(tmpfs_at) == len(remount_at) == 1
    assert tmpfs_at[0] < binds[0] < remount_at[0] < end

    # The existing runtime masks are otherwise unchanged.
    for directory in _RUNTIME_MASKS:
        assert len(_pair_indices(argv, "--tmpfs", directory)) == 1
        assert len(_pair_indices(argv, "--remount-ro", directory)) == 1


@pytest.mark.unit
def test_ac_n1_unit_plain_file_and_missing_target_leave_argv_unchanged(
        tmp_path, monkeypatch):
    """AC-N1/AC-N2: a plain or symlink-escaped /etc/resolv.conf outside the
    masks and a missing symlink target produce the unmodified argv."""
    _sandbox_dirs(tmp_path)
    state = {"target": "/run/systemd/resolve/missing", "kind": "missing"}
    _patch_virtual_resolv(monkeypatch, state)
    baseline = _argv_for(tmp_path)

    for target, kind in (
            ("/etc/resolv.conf", "file"),
            (str(tmp_path / "escaped-resolv.conf"), "file"),
            ("/run/systemd/resolve/missing", "missing")):
        state.update(target=target, kind=kind)
        argv = _argv_for(tmp_path)
        assert argv == baseline
        assert not _triple_indices(argv, ["--ro-bind", target, target])


@pytest.mark.unit
@pytest.mark.parametrize("kind", ("directory", "socket"))
def test_ac_n1_unit_masked_directory_or_socket_is_never_bound(
        kind, tmp_path, monkeypatch):
    """AC-N1 threat map: mask escape never re-exposes a host directory or
    socket; only the regular-file case gets the single-file bind."""
    _sandbox_dirs(tmp_path)
    state = {"target": _MASKED_RESOLV, "kind": kind}
    _patch_virtual_resolv(monkeypatch, state)
    argv = _argv_for(tmp_path)

    state["kind"] = "missing"
    assert argv == _argv_for(tmp_path)
    assert not _triple_indices(
        argv, ["--ro-bind", _MASKED_RESOLV, _MASKED_RESOLV])
    assert not _triple_indices(
        argv, ["--bind", _MASKED_RESOLV, _MASKED_RESOLV])


def _unix_socket_targets_under(prefix):
    targets = {}
    with open("/proc/net/unix") as f:
        for line in f:
            parts = line.strip().split(None, 7)
            if len(parts) < 8 or not parts[0].endswith(":"):
                continue
            path = parts[7]
            if not path.startswith(prefix + os.sep):
                continue
            try:
                typ = int(parts[4], 16)
            except ValueError:
                continue
            targets[(path, typ)] = {"path": path, "type": typ}
    return sorted(
        targets.values(), key=lambda item: (item["path"], item["type"]))


def _expected_systemd_entries(real_target):
    root = "/run/systemd"
    if not os.path.isdir(root) or not (
            real_target == root or real_target.startswith(root + os.sep)):
        return []
    rel = os.path.relpath(real_target, root)
    parts = rel.split(os.sep)
    entries = [
        ["d", os.path.join(*parts[:index])]
        for index in range(1, len(parts))
    ]
    entries.append(["f", rel])
    return sorted(entries)


@pytest.mark.integration
def test_ac_n2_integration_real_bwrap_resolv_file_without_runtime_exposure(
        tmp_path):
    """AC-N2 integration: real bwrap can cat /etc/resolv.conf, but the masked
    /run/systemd tree contains only the re-exposed regular file chain (or is
    empty when not applicable) and no listed host socket there is reachable."""
    if not shutil.which("bwrap"):
        pytest.skip("bwrap not installed")
    if not os.path.isfile("/etc/resolv.conf"):
        pytest.skip("host /etc/resolv.conf is not a regular-file target")
    _sandbox_dirs(tmp_path)
    cwd = tmp_path / "wd"

    try:
        with open("/etc/resolv.conf", "rb") as f:
            host_sha256 = hashlib.sha256(f.read()).hexdigest()
    except OSError:
        pytest.skip("host /etc/resolv.conf is not readable")
    real_target = os.path.realpath("/etc/resolv.conf")
    socket_controls = _unix_socket_targets_under("/run/systemd")

    spec = {
        "host_sha256": host_sha256,
        "socket_targets": socket_controls,
    }
    (cwd / "dns-spec.json").write_text(json.dumps(spec))
    probe = cwd / "dns_probe.py"
    probe.write_text(r'''
import hashlib
import json
import os
import socket
import stat
import subprocess

spec = json.load(open("dns-spec.json"))
cat = subprocess.run(
    ["/bin/cat", "/etc/resolv.conf"], capture_output=True)
entries = []
root = "/run/systemd"
if os.path.isdir(root):
    for base, dirs, files in os.walk(root):
        for name in sorted(dirs + files):
            path = os.path.join(base, name)
            mode = os.lstat(path).st_mode
            if stat.S_ISDIR(mode):
                kind = "d"
            elif stat.S_ISREG(mode):
                kind = "f"
            elif stat.S_ISSOCK(mode):
                kind = "s"
            else:
                kind = "other"
            entries.append([kind, os.path.relpath(path, root)])

types = {
    1: socket.SOCK_STREAM,
    2: socket.SOCK_DGRAM,
    5: getattr(socket, "SOCK_SEQPACKET", None),
}
socket_results = []
for item in spec["socket_targets"]:
    result = {"path": item["path"], "type": item["type"]}
    sock_type = types.get(item["type"])
    if sock_type is None:
        result["outcome"] = "unsupported-type"
    else:
        sock = socket.socket(socket.AF_UNIX, sock_type)
        sock.settimeout(0.5)
        try:
            sock.connect(item["path"])
            result["outcome"] = "connected"
        except OSError as e:
            result["outcome"] = "failed"
            result["errno"] = e.errno
        finally:
            sock.close()
    socket_results.append(result)

with open("dns-report.json", "w") as f:
    json.dump({
        "cat_rc": cat.returncode,
        "cat_sha256": hashlib.sha256(cat.stdout).hexdigest(),
        "entries": sorted(entries),
        "socket_results": socket_results,
    }, f)
''')

    argv = _argv_for(tmp_path)
    proc = subprocess.run(
        argv + [_WORKER_PYTHON, "dns_probe.py"],
        capture_output=True, text=True, timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    report = json.loads((cwd / "dns-report.json").read_text())

    assert report["cat_rc"] == 0
    assert report["cat_sha256"] == host_sha256
    assert report["entries"] == _expected_systemd_entries(real_target)
    assert not any(
        kind == "s" for kind, _relpath in report["entries"])
    if socket_controls:
        assert len(report["socket_results"]) == len(socket_controls)
        assert all(
            item["outcome"] == "failed"
            for item in report["socket_results"])
