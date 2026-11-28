import json
import os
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


RUNNERS = {"fake": FakeRunner, "acpx": AcpxRunner}
