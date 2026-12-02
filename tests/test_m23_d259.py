"""D-259: preserve scope ambiguity without weakening termination proof."""

import pytest

import scopepilot.runners as runners


@pytest.mark.unit
@pytest.mark.parametrize("load,active,sub,cgroup", [
    ("loaded", "activating", "start", "/unit.scope"),
    ("not-found", "activating", "start", ""),
])
def test_scope_startup_transient_resolves(monkeypatch, tmp_path, load, active, sub, cgroup):
    runner = runners.LocalRunner(str(tmp_path / "state.json"))
    record = {"scope_unit": "unit.scope", "pid": 123}
    monkeypatch.setattr(runner, "_load", lambda: {"handles": {"h": record}})
    monkeypatch.setattr(runners, "_has_scope_identity", lambda h: True)
    monkeypatch.setattr(runners, "_validate_bound_scope_record", lambda h: ("unit.scope", None))
    monkeypatch.setattr(runners, "_normalize_bound_cgroup_path", lambda path, unit: path)
    monkeypatch.setattr(runners, "_read_cgroup_dir_state", lambda *a, **k: {"exists": False})
    shows = iter([
        {"ok": True, "LoadState": load, "ActiveState": active,
         "SubState": sub, "ControlGroup": cgroup},
        {"ok": True, "LoadState": "not-found", "ActiveState": "inactive",
         "SubState": "dead", "ControlGroup": ""},
    ])
    monkeypatch.setattr(runners, "_systemd_show_unit", lambda unit: next(shows))

    first = runner.inspect("h")
    assert first["status"] == "unknown"
    assert first["provisional"] is True
    assert first["reason"] and ("activating" in first["reason"])
    assert runner.inspect("h")["status"] == "exited"


@pytest.mark.unit
@pytest.mark.parametrize("info", [
    {"reason": "scope InvocationID mismatch", "identity_mismatch": True},
    {"reason": "systemctl unavailable"},
    {},
])
def test_nonstartup_ambiguity_fails_closed_with_reason(monkeypatch, tmp_path, info):
    runner = runners.LocalRunner(str(tmp_path / "state.json"))
    monkeypatch.setattr(runner, "_load", lambda: {"handles": {"h": {"pid": 123}}})
    monkeypatch.setattr(runners, "_has_scope_identity", lambda h: True)
    monkeypatch.setattr(runners, "_observe_scope_state", lambda h: ("ambiguous", info))
    result = runner.inspect("h")
    assert result["status"] == "unknown"
    assert result.get("provisional") is not True
    assert result["reason"] == info.get("reason", "scope observation ambiguous")


@pytest.mark.unit
def test_scope_not_visible_before_exit_evidence_is_provisional(monkeypatch, tmp_path):
    runner = runners.LocalRunner(str(tmp_path / "state.json"))
    record = {"pid": 123, "attempt_dir": str(tmp_path), "scope_unit": "unit.scope"}
    monkeypatch.setattr(runner, "_load", lambda: {"handles": {"h": record}})
    monkeypatch.setattr(runners, "_has_scope_identity", lambda h: True)
    monkeypatch.setattr(runners, "_observe_scope_state", lambda h: ("gone", {}))
    codes = iter([None, 0])
    monkeypatch.setattr(runner, "_read_exit_code", lambda *args: next(codes))
    result = runner.inspect("h")
    assert result["status"] == "unknown"
    assert result["provisional"] is True
    assert result["reason"]
    assert runner.inspect("h")["status"] == "exited"
