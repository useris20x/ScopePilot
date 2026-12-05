"""Host-side helper that attaches controlled slirp4netns egress to one
worker network namespace. This file is executed as a standalone script by
sandbox_argv before the worker enters its outer user/network namespace;
it intentionally has no package imports."""

import os
import select
import shlex
import signal
import subprocess
import sys
import time

STARTUP_TIMEOUT_S = 8.0
STOP_GRACE_S = 5.0


def _log(path, message):
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write(message.rstrip() + "\n")
    except OSError:
        pass


def _terminate(proc, sig=signal.SIGTERM):
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.send_signal(sig)
    except OSError:
        pass


def _cleanup_slirp(proc):
    if proc is None or proc.poll() is not None:
        return
    _terminate(proc)
    try:
        proc.wait(timeout=1)
    except subprocess.TimeoutExpired:
        _terminate(proc, signal.SIGKILL)
        try:
            proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            pass


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) < 4 or "--" not in args:
        print("usage: netns.py STATE_DIR SLIRP4NETNS -- COMMAND...", file=sys.stderr)
        return 125
    sep = args.index("--")
    state_dir, slirp = args[0], args[1]
    cmd = args[sep + 1:]
    if not cmd or not os.path.isabs(state_dir):
        print("netns: bad state dir or empty command", file=sys.stderr)
        return 125
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    os.chmod(state_dir, 0o700)
    pid_path = os.path.join(state_dir, "child-pid")
    ready_path = os.path.join(state_dir, "ready")
    resolv_path = os.path.join(state_dir, "resolv.conf")
    log_path = os.path.join(state_dir, "helper.log")
    for path in (pid_path, ready_path):
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
    with open(resolv_path, "w", encoding="ascii") as f:
        f.write("nameserver 10.0.2.3\n")
    os.chmod(resolv_path, 0o600)

    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL)
    try:
        slirp_err = open(log_path, "ab", buffering=0)
    except OSError:
        slirp_err = subprocess.DEVNULL
    slirp_proc = None
    ready_write = None
    cancel_requested = False
    cancel_at = None

    def on_stop(_sig, _frame):
        nonlocal cancel_requested, cancel_at
        if not cancel_requested:
            cancel_requested = True
            cancel_at = time.monotonic()
            _terminate(proc)

    signal.signal(signal.SIGTERM, on_stop)
    signal.signal(signal.SIGINT, on_stop)

    try:
        deadline = time.monotonic() + STARTUP_TIMEOUT_S
        child_pid = None
        while time.monotonic() < deadline:
            try:
                with open(pid_path, "r", encoding="ascii") as f:
                    child_pid = int(f.read().strip())
                if child_pid > 0:
                    break
            except (OSError, ValueError):
                pass
            if proc.poll() is not None:
                _log(log_path, "netns: namespace command exited before setup")
                return 124
            time.sleep(0.02)
        if not child_pid:
            _log(log_path, "netns: timed out waiting for namespace pid")
            _terminate(proc)
            return 124

        ready_read, ready_write = os.pipe()
        exit_read, exit_write = os.pipe()
        try:
            slirp_proc = subprocess.Popen(
                [slirp, "--configure", "--mtu=65520",
                 "--disable-host-loopback", f"--ready-fd={ready_write}",
                 f"--exit-fd={exit_read}",
                 str(child_pid), "tap0"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=slirp_err,
                pass_fds=(ready_write, exit_read))
        except OSError as exc:
            _log(log_path, f"netns: slirp4netns failed to start: {exc}")
            _terminate(proc)
            return 124
        finally:
            os.close(ready_write)
            ready_write = None
            os.close(exit_read)
        # exit_write stays open in this helper. If the helper is SIGKILLed,
        # the kernel closes it and slirp exits instead of becoming orphaned.

        remaining = max(0.0, deadline - time.monotonic())
        try:
            readable, _, _ = select.select([ready_read], [], [], remaining)
        except InterruptedError:
            readable = []
        ready_byte = b""
        if readable:
            try:
                ready_byte = os.read(ready_read, 1)
            except OSError:
                ready_byte = b""
        os.close(ready_read)
        if (not ready_byte or slirp_proc.poll() is not None
                or proc.poll() is not None):
            detail = "slirp4netns did not configure egress"
            if proc.poll() is not None:
                detail = "namespace command exited during egress setup"
            _log(log_path, "netns: " + detail)
            _terminate(proc)
            _terminate(slirp_proc)
            return 124
        try:
            fd = os.open(ready_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(fd)
        except OSError as exc:
            _log(log_path, f"netns: ready signal failed: {exc}")
            _terminate(proc)
            _terminate(slirp_proc)
            return 124

        while True:
            rc = proc.poll()
            if rc is not None:
                if rc < 0:
                    _cleanup_slirp(slirp_proc)
                    sig = -rc
                    signal.signal(sig, signal.SIG_DFL)
                    os.kill(os.getpid(), sig)
                return rc
            if cancel_requested and time.monotonic() - cancel_at > STOP_GRACE_S:
                _terminate(proc, signal.SIGKILL)
            time.sleep(0.05)
    finally:
        if ready_write is not None:
            try:
                os.close(ready_write)
            except OSError:
                pass
        _cleanup_slirp(slirp_proc)
        if slirp_err is not subprocess.DEVNULL:
            try:
                slirp_err.close()
            except OSError:
                pass


if __name__ == "__main__":
    sys.exit(main())
