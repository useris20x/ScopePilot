import json
import os
import shlex
import signal
import subprocess
import tempfile
from typing import Protocol

OUTCOMES = ("completed", "needs_decision", "retryable_failure",
            "permanent_failure", "unknown")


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
        tmp = self.state_path + ".tmp"
        with open(tmp, "w") as f:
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
        # /proc state: zombies ("Z") report alive to kill(pid,0) — check
        # the state char so a terminated child reads as exited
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


class AcpxRunner:
    """Unattended backend (§6.2). Requires a pinned acpx install."""

    name = "acpx"

    def __init__(self, profile_dir: str):
        self.profile_dir = profile_dir

    def _unavailable(self):
        raise RuntimeError(
            "acpx is not installed; this backend is unavailable until the "
            "pinned version is enrolled (see Technical_Specification.md §6.2)"
        )

    start = inspect = send_answer = cancel = collect = lambda self, *a, **k: (
        self._unavailable())


RUNNERS = {"fake": FakeRunner, "acpx": AcpxRunner, "local": LocalRunner}
