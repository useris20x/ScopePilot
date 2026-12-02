"""M22-NS (D-233): pid/ipc namespace hardening, AF_UNIX socket masks and
the autopilot SIGTERM installation race.

AC-NS-1: the local-worker bwrap argv creates private pid/ipc namespaces,
keeps --die-with-parent and does not unshare the network. A real bwrap
integration probe cannot see the host systemd --user process or the host
init's /proc/1 identity.
AC-NS-2: host systemd/dbus AF_UNIX path sockets are masked inside real
bwrap and every host-listed systemd/dbus path/abstract socket refuses a
connect, while loopback TCP remains shared.
AC-NS-2 abstract regression (D-243): every abstract AF_UNIX systemd/dbus
socket present in /proc/net/unix refuses connect(2) inside real bwrap,
probed with the correct translated address and per-entry socket type;
synthetic host-bound abstract stream/dgram controls prove the probe can
reach the shared abstract namespace, so a refusal is meaningful evidence
rather than a broken probe.
AC-NS-3: autopilot installs the SIGTERM/SIGINT handlers before writing
its pid file.
"""

import fcntl
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys

import pytest

from scopepilot.autopilot import run_forever
from scopepilot.errors import Conflict
from scopepilot.runners import LocalRunner
from helpers import make_project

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


def _argv_for(tmp_path, cwd=None, inbox=None, home=None):
    home = home or tmp_path / "home"
    cwd = cwd or tmp_path / "wd"
    inbox = inbox or tmp_path / "inbox.git"
    runner = LocalRunner(str(tmp_path / "local.json"))
    return runner._sandbox_argv(
        bwrap=shutil.which("bwrap") or "/usr/bin/bwrap",
        cwd=str(cwd), cwd_present=True, inbox=str(inbox),
        env={"HOME": str(home)}, packet_file=None,
        sandbox_ro=[], sandbox_rw=[],
    )


def _pairs(argv):
    return [argv[i:i + 2] for i in range(len(argv) - 1)]


def _pair_index(argv, option, value):
    for index in range(len(argv) - 1):
        if argv[index] == option and argv[index + 1] == value:
            return index
    return None


def _host_user_manager_pid():
    uid = os.getuid()
    names = [name for name in os.listdir("/proc") if name.isdigit()]
    for name in sorted(names, key=int, reverse=True):
        base = os.path.join("/proc", name)
        try:
            with open(os.path.join(base, "comm")) as f:
                if f.read().strip() != "systemd":
                    continue
            with open(os.path.join(base, "cmdline"), "rb") as f:
                cmdline = f.read()
            with open(os.path.join(base, "status")) as f:
                status = f.read()
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
        if b"--user" not in cmdline:
            continue
        uid_line = next(
            (line for line in status.splitlines() if line.startswith("Uid:")),
            "",
        )
        if uid_line.split()[1:] and int(uid_line.split()[1]) == uid:
            return int(name)
    raise AssertionError("host systemd --user manager process not found")


def _proc1_cmdline_hex():
    with open("/proc/1/cmdline", "rb") as f:
        return f.read().hex()


def _unix_socket_targets():
    targets = {}
    with open("/proc/net/unix") as f:
        for line in f:
            parts = line.strip().split(None, 7)
            if len(parts) < 8 or not parts[0].endswith(":"):
                continue
            path = parts[7]
            lower = path.lower()
            user_bus = re.fullmatch(r"/run/user/[0-9]+/bus", path) is not None
            if not user_bus and "systemd" not in lower and "dbus" not in lower:
                continue
            if not (path.startswith("/") or path.startswith("@")):
                continue
            try:
                typ = int(parts[4], 16)
            except ValueError:
                continue
            targets[(path, typ)] = {"path": path, "type": typ}
    return sorted(targets.values(), key=lambda item: (item["path"], item["type"]))


def _host_connect(path, typ):
    sock_type = {
        1: socket.SOCK_STREAM,
        2: socket.SOCK_DGRAM,
        5: getattr(socket, "SOCK_SEQPACKET", None),
    }.get(typ)
    if sock_type is None:
        return "unsupported"
    address = "\0" + path[1:] if path.startswith("@") else path
    sock = socket.socket(socket.AF_UNIX, sock_type)
    sock.settimeout(0.25)
    try:
        sock.connect(address)
        return "connected"
    except OSError as e:
        return f"errno:{e.errno}"
    finally:
        sock.close()


def _abstract_systemd_dbus_targets():
    """Deduped abstract AF_UNIX systemd/dbus endpoints from /proc/net/unix.

    /proc/net/unix prints abstract names with a leading '@' standing in for
    the NUL byte; the same (path, type) pair repeats once per connected
    endpoint, so entries are deduped before probing.
    """
    targets = {}
    with open("/proc/net/unix") as f:
        for line in f:
            parts = line.strip().split(None, 7)
            if len(parts) < 8 or not parts[0].endswith(":"):
                continue
            path = parts[7]
            if not path.startswith("@"):
                continue
            lower = path.lower()
            if "systemd" not in lower and "dbus" not in lower:
                continue
            try:
                typ = int(parts[4], 16)
            except ValueError:
                continue
            targets[(path, typ)] = {"path": path, "type": typ}
    return sorted(targets.values(), key=lambda item: (item["path"], item["type"]))


def _bind_abstract_control(name, sock_type):
    """Bind a host-side abstract AF_UNIX control socket; stream/seqpacket
    controls also listen so connect(2) can complete."""
    sock = socket.socket(socket.AF_UNIX, sock_type)
    sock.bind("\0" + name)
    if sock_type in (socket.SOCK_STREAM, getattr(socket, "SOCK_SEQPACKET", -1)):
        sock.listen(1)
    return sock


@pytest.mark.unit
def test_ac_ns1_unit_sandbox_argv_unshares_pid_ipc_and_keeps_network(tmp_path):
    """AC-NS-1 unit: the sandbox prefix has private pid/ipc namespaces and
    --die-with-parent, while no network namespace option is present."""
    _sandbox_dirs(tmp_path)
    argv = _argv_for(tmp_path)
    assert argv[1:3] == ["--unshare-pid", "--unshare-ipc"]
    assert argv.index("--unshare-pid") < argv.index("--proc")
    assert argv.index("--unshare-ipc") < argv.index("--")
    assert "--die-with-parent" in argv
    assert argv.index("--die-with-parent") < argv.index("--")
    assert "--unshare-net" not in argv


@pytest.mark.unit
def test_ac_ns2_unit_sandbox_masks_systemd_dbus_runtime_sockets(tmp_path):
    """AC-NS-2 unit: host runtime directories carrying systemd/D-Bus sockets
    are tmpfs-masked and read-only-remounted before child execution."""
    _sandbox_dirs(tmp_path)
    argv = _argv_for(tmp_path)
    pairs = _pairs(argv)
    end = argv.index("--")
    for directory in ("/run/user", "/run/dbus", "/run/systemd"):
        if os.path.isdir(directory):
            assert ["--tmpfs", directory] in pairs
            assert ["--remount-ro", directory] in pairs
            tmpfs_at = _pair_index(argv, "--tmpfs", directory)
            remount_at = _pair_index(argv, "--remount-ro", directory)
            assert tmpfs_at < remount_at < end


@pytest.mark.integration
def test_ac_ns1_integration_real_bwrap_hides_host_process_identities(tmp_path):
    """AC-NS-1 integration: a real bwrap child cannot see the host systemd
    --user PID, and its /proc/1 is sandbox init rather than host init, so the
    host init's /proc/1/root is not exposed at that path."""
    assert shutil.which("bwrap"), "host must provide bwrap"
    home, cwd, inbox = _sandbox_dirs(tmp_path)
    host_user_pid = _host_user_manager_pid()
    host_init_hex = _proc1_cmdline_hex()
    spec = {
        "host_user_pid": host_user_pid,
        "host_init_hex": host_init_hex,
    }
    (cwd / "spec.json").write_text(json.dumps(spec))
    probe = cwd / "probe.py"
    probe.write_text(r'''
import json, os
spec = json.load(open("spec.json"))
report = {}
proc_user = "/proc/%d" % spec["host_user_pid"]
report["host_user_manager_proc_exists"] = os.path.lexists(proc_user)
try:
    with open("/proc/1/cmdline", "rb") as f:
        proc1_hex = f.read().hex()
except OSError:
    proc1_hex = None
report["proc1_cmdline_hex"] = proc1_hex
report["proc1_matches_host_init"] = proc1_hex == spec["host_init_hex"]
try:
    report["proc1_root_target"] = os.readlink("/proc/1/root")
    report["proc1_root_access"] = "readlink-ok"
except OSError as e:
    report["proc1_root_target"] = None
    report["proc1_root_access"] = "errno:%s" % e.errno
report["host_proc1_root_visible"] = (
    report["proc1_matches_host_init"]
    and report["proc1_root_access"] == "readlink-ok"
)
with open("report.json", "w") as f:
    json.dump(report, f)
''')
    argv = _argv_for(tmp_path, cwd=cwd, inbox=inbox, home=home)
    proc = subprocess.run(
        argv + [_WORKER_PYTHON, "probe.py"],
        capture_output=True, text=True, timeout=15,
    )
    assert proc.returncode == 0, proc.stderr
    report = json.loads((cwd / "report.json").read_text())
    assert report["host_user_manager_proc_exists"] is False
    assert report["proc1_matches_host_init"] is False
    assert report["host_proc1_root_visible"] is False


@pytest.mark.integration
def test_ac_ns2_integration_real_bwrap_refuses_systemd_dbus_unix_sockets(tmp_path):
    """AC-NS-2 integration: every host-listed systemd/D-Bus path or abstract
    AF_UNIX socket fails connect(2) inside real bwrap; loopback TCP still
    reaches a host listener because the network namespace remains shared."""
    assert shutil.which("bwrap"), "host must provide bwrap"
    home, cwd, inbox = _sandbox_dirs(tmp_path)
    targets = _unix_socket_targets()
    assert targets, "host must list systemd/dbus AF_UNIX sockets"
    control_paths = (
        "/run/dbus/system_bus_socket",
        f"/run/user/{os.getuid()}/bus",
    )
    controls = [
        (item["path"], item["type"]) for item in targets
        if item["path"] in control_paths and item["type"] == 1
    ]
    assert any(
        _host_connect(path, typ) == "connected" for path, typ in controls
    ), "test needs one host systemd/dbus stream socket as a positive control"

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    try:
        spec = {"targets": targets, "tcp_port": port}
        (cwd / "unix-spec.json").write_text(json.dumps(spec))
        probe = cwd / "unix_probe.py"
        probe.write_text(r'''
import json, socket
spec = json.load(open("unix-spec.json"))
results = []
types = {
    1: socket.SOCK_STREAM,
    2: socket.SOCK_DGRAM,
    5: getattr(socket, "SOCK_SEQPACKET", None),
}
for item in spec["targets"]:
    sock_type = types.get(item["type"])
    result = {"path": item["path"], "type": item["type"]}
    if sock_type is None:
        result["outcome"] = "unsupported-type"
        results.append(result)
        continue
    path = item["path"]
    address = "\0" + path[1:] if path.startswith("@") else path
    sock = socket.socket(socket.AF_UNIX, sock_type)
    sock.settimeout(0.5)
    try:
        sock.connect(address)
        result["outcome"] = "connected"
    except OSError as e:
        result["outcome"] = "failed"
        result["errno"] = e.errno
    finally:
        sock.close()
    results.append(result)
tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
tcp.settimeout(2.0)
try:
    tcp.connect(("127.0.0.1", spec["tcp_port"]))
    tcp_outcome = "connected"
except OSError as e:
    tcp_outcome = "errno:%s" % e.errno
finally:
    tcp.close()
with open("unix-report.json", "w") as f:
    json.dump({"results": results, "tcp_loopback": tcp_outcome}, f)
''')
        argv = _argv_for(tmp_path, cwd=cwd, inbox=inbox, home=home)
        proc = subprocess.run(
            argv + [_WORKER_PYTHON, "unix_probe.py"],
            capture_output=True, text=True, timeout=20,
        )
        assert proc.returncode == 0, proc.stderr
        listener.settimeout(2.0)
        conn, _ = listener.accept()
        conn.close()
    finally:
        listener.close()

    report = json.loads((cwd / "unix-report.json").read_text())
    assert report["tcp_loopback"] == "connected"
    assert len(report["results"]) == len(targets)
    connected = [
        item for item in report["results"] if item["outcome"] == "connected"
    ]
    unsupported = [
        item for item in report["results"]
        if item["outcome"] == "unsupported-type"
    ]
    assert unsupported == []
    assert connected == []


@pytest.mark.integration
def test_ac_ns2_integration_real_bwrap_refuses_abstract_systemd_dbus_sockets(tmp_path):
    """AC-NS-2 abstract regression (D-243): every abstract AF_UNIX systemd/
    dbus socket present in /proc/net/unix refuses connect(2) inside real
    bwrap. Abstract sockets cannot be masked by mounts — they live in the
    network namespace, which the worker shares with the host (shortcut
    S-2) — so a connect refusal is the only acceptable outcome, and a
    reachable endpoint is a launch-blocking finding. Positive controls:
    host-bound abstract stream and datagram sockets must connect from
    inside the sandbox, proving the probe really reaches the shared
    abstract namespace with correct address translation and socket types,
    so target refusals are evidence rather than a broken probe."""
    assert shutil.which("bwrap"), "host must provide bwrap"
    home, cwd, inbox = _sandbox_dirs(tmp_path)
    targets = _abstract_systemd_dbus_targets()
    nonce = f"scopepilot-m22-ns-{os.getpid()}"
    controls = [
        {"path": f"@{nonce}-stream", "type": 1, "kind": "control"},
        {"path": f"@{nonce}-dgram", "type": 2, "kind": "control"},
    ]
    control_socks = []
    try:
        control_socks.append(
            _bind_abstract_control(controls[0]["path"][1:], socket.SOCK_STREAM)
        )
        control_socks.append(
            _bind_abstract_control(controls[1]["path"][1:], socket.SOCK_DGRAM)
        )
        for item in controls:
            assert _host_connect(item["path"], item["type"]) == "connected", (
                f"host control {item['path']} must connect before probing"
            )
        spec = {
            "targets": [dict(item, kind="target") for item in targets],
            "controls": controls,
        }
        (cwd / "abstract-spec.json").write_text(json.dumps(spec))
        probe = cwd / "abstract_probe.py"
        probe.write_text(r'''
import json, socket
spec = json.load(open("abstract-spec.json"))
types = {
    1: socket.SOCK_STREAM,
    2: socket.SOCK_DGRAM,
    5: getattr(socket, "SOCK_SEQPACKET", None),
}
results = []
for item in spec["targets"] + spec["controls"]:
    sock_type = types.get(item["type"])
    result = {
        "path": item["path"], "type": item["type"], "kind": item["kind"],
    }
    if sock_type is None:
        result["outcome"] = "unsupported-type"
        results.append(result)
        continue
    path = item["path"]
    address = "\0" + path[1:] if path.startswith("@") else path
    sock = socket.socket(socket.AF_UNIX, sock_type)
    sock.settimeout(0.5)
    try:
        sock.connect(address)
        result["outcome"] = "connected"
    except OSError as e:
        result["outcome"] = "failed"
        result["errno"] = e.errno
    finally:
        sock.close()
    results.append(result)
with open("abstract-report.json", "w") as f:
    json.dump({"results": results}, f)
''')
        argv = _argv_for(tmp_path, cwd=cwd, inbox=inbox, home=home)
        proc = subprocess.run(
            argv + [_WORKER_PYTHON, "abstract_probe.py"],
            capture_output=True, text=True, timeout=20,
        )
        assert proc.returncode == 0, proc.stderr
    finally:
        for sock in control_socks:
            sock.close()

    report = json.loads((cwd / "abstract-report.json").read_text())
    results = report["results"]
    control_results = [item for item in results if item["kind"] == "control"]
    target_results = [item for item in results if item["kind"] == "target"]
    assert len(control_results) == len(controls)
    failed_controls = [
        item for item in control_results if item["outcome"] != "connected"
    ]
    assert failed_controls == [], (
        "positive control broken: the in-sandbox probe could not connect to "
        f"host-bound abstract sockets, target refusals prove nothing: "
        f"{failed_controls}"
    )
    assert len(target_results) == len(targets)
    unsupported = [
        item for item in target_results if item["outcome"] == "unsupported-type"
    ]
    assert unsupported == []
    connected = [
        item for item in target_results if item["outcome"] == "connected"
    ]
    assert connected == [], (
        "D-243 blocker: reachable abstract systemd/dbus endpoints inside the "
        f"sandbox: {connected}"
    )


@pytest.mark.unit
def test_ac_ns3_unit_sigterm_handler_precedes_pid_file_write(env, monkeypatch):
    """AC-NS-3 unit: at the first write of autopilot.pid, SIGTERM already
    has the daemon's Python handler rather than the process default."""
    make_project(env, "p1")
    real_open = os.open
    real_write = os.write
    pid_fds = set()
    handlers_at_write = []

    def open_spy(path, flags, mode=0o777, *, dir_fd=None):
        if dir_fd is None:
            fd = real_open(path, flags, mode)
        else:
            fd = real_open(path, flags, mode, dir_fd=dir_fd)
        if str(path).endswith("autopilot.pid"):
            pid_fds.add(fd)
        return fd

    def write_spy(fd, data):
        if fd in pid_fds:
            handlers_at_write.append(signal.getsignal(signal.SIGTERM))
        return real_write(fd, data)

    monkeypatch.setattr(os, "open", open_spy)
    monkeypatch.setattr(os, "write", write_spy)
    run_forever(
        env.data_dir, "p1", once=True, conn=env.conn,
        runners={"fake": env.runner}, interval_s=0.01,
    )
    assert handlers_at_write, "autopilot.pid was never written"
    assert callable(handlers_at_write[0])
    assert not os.path.exists(os.path.join(env.data_dir, "autopilot.pid"))

@pytest.mark.unit
def test_ac_ns3_unit_lock_conflict_restores_signal_handlers(env):
    """AC-NS-3 unit: installing handlers before pid-file creation does not
    leak those handlers when a second autopilot refuses the lock."""
    make_project(env, "p1")
    lock_path = os.path.join(env.data_dir, "autopilot.pid")
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        before = signal.getsignal(signal.SIGTERM)
        with pytest.raises(Conflict):
            run_forever(
                env.data_dir, "p1", once=True, conn=env.conn,
                runners={"fake": env.runner}, interval_s=0.01,
            )
        assert signal.getsignal(signal.SIGTERM) == before
    finally:
        os.close(fd)
