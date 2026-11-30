"""D-164: direct unit tests for scheduler._corroborate_never — the
binding that decides whether a runner 'never' probe is release
evidence. No database, reserve or reconcile: the probe edges
(before/after start-activity tuples, intent_before/intent_after
launch-intent samples) are passed in directly and the two
decision-time re-reads — _launch_intent_sample and _start_activity —
are monkeypatched."""

import pytest

from scopepilot import scheduler


SETTLED = (True, 111, 222)            # (settled, st_mtime_ns, st_ino)
SETTLED_REWRITTEN = (True, 333, 444)  # same settledness, new identity
UNSETTLED = (False, 111, 222)
INTENT_ERROR = scheduler._LAUNCH_INTENT_ERROR
QUIET = (0, 0)                        # (finished, live) start activity
ATTEMPT = "att-1"


class StubRunner:
    """Only handle_for is read by _corroborate_never."""

    def __init__(self, handle=None):
        self._handle = handle

    def handle_for(self, attempt_id):
        return self._handle


def _patch_intent(monkeypatch, sample):
    monkeypatch.setattr(
        scheduler, "_launch_intent_sample", lambda conn, aid: sample)


def _patch_activity(monkeypatch, sample):
    monkeypatch.setattr(
        scheduler, "_start_activity", lambda aid: sample)


def _corroborate(runner=None, probe="never", before=QUIET, after=QUIET,
                 intent_before=SETTLED, intent_after=SETTLED):
    return scheduler._corroborate_never(
        None, runner or StubRunner(), ATTEMPT, probe,
        before, after, intent_before, intent_after)


@pytest.mark.parametrize("intent_before,intent_after", [
    (None, SETTLED),                  # intent appeared mid-window
    (UNSETTLED, SETTLED),             # settled mid-window
    (SETTLED, SETTLED_REWRITTEN),     # rewritten, same settledness
    (SETTLED, None),                  # intent disappeared
])
def test_ac1_intent_change_across_probe_edges_vetoes(
        monkeypatch, intent_before, intent_after):
    """AC-1: the launch-intent record changed across the probe window
    — the 'never' predates the launch decision that change records,
    so it is 'unknown' even when the decision re-sample is releasable
    and equal to the after edge."""
    _patch_intent(monkeypatch, intent_after)   # decision == after edge
    _patch_activity(monkeypatch, QUIET)
    assert _corroborate(
        intent_before=intent_before,
        intent_after=intent_after) == "unknown"


def test_ac1_decision_resample_change_vetoes(monkeypatch):
    """AC-1: the intent changed between the post-probe edge and the
    decision-time re-sample — the sample is stale → 'unknown'."""
    _patch_activity(monkeypatch, QUIET)
    decision = {"sample": SETTLED}
    monkeypatch.setattr(
        scheduler, "_launch_intent_sample",
        lambda conn, aid: decision["sample"])
    for sample in (SETTLED_REWRITTEN, UNSETTLED, None, INTENT_ERROR):
        decision["sample"] = sample
        assert _corroborate() == "unknown"


def test_ac1_unsettled_or_unreadable_intent_vetoes(monkeypatch):
    """AC-1: an intent identical at every edge but UNSETTLED (its
    start may still be in flight) or unreadable fails closed — the
    releasability check vetoes a stable non-settled sample."""
    _patch_activity(monkeypatch, QUIET)
    for intent in (UNSETTLED, INTENT_ERROR):
        _patch_intent(monkeypatch, intent)
        assert _corroborate(
            intent_before=intent, intent_after=intent) == "unknown"


def test_ac2_live_start_at_probe_edge_vetoes(monkeypatch):
    """AC-2: before[1] nonzero — a start call was live when the
    'never' was sampled → untrusted, even with the activity tuple
    identical at every other read."""
    _patch_intent(monkeypatch, SETTLED)
    _patch_activity(monkeypatch, (0, 1))
    assert _corroborate(before=(0, 1), after=(0, 1)) == "unknown"


def test_ac2_start_completed_inside_window_vetoes(monkeypatch):
    """AC-2: after != before — a start began AND finished inside the
    probe window (finished count ticked) → untrusted even with no
    start live at either edge."""
    _patch_intent(monkeypatch, SETTLED)
    _patch_activity(monkeypatch, (1, 0))
    assert _corroborate(before=QUIET, after=(1, 0)) == "unknown"


def test_ac2_start_activity_before_decision_vetoes(monkeypatch):
    """AC-2: the registry changed between the post-probe edge and the
    decision-time re-read → 'unknown'."""
    _patch_intent(monkeypatch, SETTLED)
    _patch_activity(monkeypatch, (1, 0))   # decision re-read differs
    assert _corroborate(before=QUIET, after=QUIET) == "unknown"


def test_d164_stable_settled_intent_quiet_registry_returns_never(
        monkeypatch):
    """A 'never' bounded by a releasable intent identical at both
    probe edges and the decision re-sample — or by no intent at all —
    a registry quiet at every read and no durable handle stands."""
    _patch_activity(monkeypatch, QUIET)
    for intent in (None, SETTLED):
        _patch_intent(monkeypatch, intent)
        assert _corroborate(
            intent_before=intent, intent_after=intent) == "never"


def test_d164_persisted_handle_outranks_never(monkeypatch):
    """A durable runner handle contradicts the 'never' probe —
    'launched' outranks every veto, even an unsettled/unreadable
    intent and live start activity."""
    _patch_intent(monkeypatch, INTENT_ERROR)
    _patch_activity(monkeypatch, (1, 1))
    assert _corroborate(
        runner=StubRunner(handle="h-1"), before=(0, 1), after=(1, 1),
        intent_before=UNSETTLED, intent_after=INTENT_ERROR) \
        == "launched"


def test_d164_non_never_probe_passes_through(monkeypatch):
    """Corroboration binds 'never' evidence only — every other probe
    verdict is returned unchanged without touching either registry."""
    def boom(*args):
        raise AssertionError("must not be sampled")
    monkeypatch.setattr(scheduler, "_launch_intent_sample", boom)
    monkeypatch.setattr(scheduler, "_start_activity", boom)
    for probe in ("launched", "unknown"):
        assert _corroborate(
            probe=probe, intent_before=None,
            intent_after=None) == probe
