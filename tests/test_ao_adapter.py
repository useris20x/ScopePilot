"""Unit + CLI integration tests for the D-161/D-171 orchestrator rules
adapter (M11) — ``scopepilot ao enable|disable|status``.

Real AO 0.15.6 config shape (CONFIRMED 2026-11-30 against a throwaway
registered project — critic F1/F2 refuted the nested-field fake):

- ``config.orchestrator`` = ``{"agent": <h>, "agentConfig": {}}`` — NO
  nested ``rules`` field;
- ``--orchestrator-agent`` writes ``config.orchestrator.agent``;
- ``--orchestrator-rules`` writes the TOP-LEVEL sibling
  ``config.orchestratorRules``; an empty value removes the key
  (``json:",omitempty"``);
- ``--orchestrator-rules-file`` writes the independent sibling
  ``config.orchestratorRulesFile``.

Every test names the AC it covers:

- AC-E1 enable: refuses an unknown harness, an existing state file, a
  failed ``project get``, a project with ``orchestratorRulesFile`` set
  or non-string round-trip fields — all WITHOUT saving state or
  changing AO — then snapshots ``{orchestrator, orchestratorRules?,
  orchestratorRulesFile?}`` (absent vs empty preserved) atomically at
  0600 BEFORE one documented ``project set-config``.
- AC-D1 disable: no saved state → refusal with NO AO call; restores
  the recorded agent and exact prior rules in one set-config (absent
  prior sends ``""``), then READS BACK the live config — any mismatch
  (orchestrator/rules/rulesFile) or read failure KEEPS the backup;
  the file is deleted only after a verified restore.
- AC-S1 status: ``enabled`` (saved state + sibling rules carry the
  packaged rules' exact version-marker line), ``disabled`` (neither),
  ``drifted`` otherwise — including reverse drift (live rules reverted
  to the prior value while state remains) and a nested-field marker
  that is NOT ours.

All ``ao`` calls go to a fake executable on AO_BIN that records argv and
serves canned project state with the real sibling-field semantics — no
live AO daemon, no real config writes. The packaged
``scopepilot/ao_rules.md`` is owned by the parallel rules task; these
tests monkeypatch ``ao_adapter._load_rules`` so they do not depend on
it landing.
"""
import json
import os
import stat
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent))

from scopepilot import ao_adapter, cli
from scopepilot.errors import Conflict, ScopePilotError


# Canned packaged-rules text standing in for scopepilot/ao_rules.md;
# carries the AC-E2 version marker line.
FAKE_RULES = ("# ScopePilot orchestrator rules\n"
              "scopepilot-rules-version: 1\n"
              "Plan and dispatch through the scopepilot CLI only.\n")

# A fake `ao` daemon with the CONFIRMED real 0.15.6 field placement:
# --orchestrator-agent writes config.orchestrator.agent (an empty value
# removes the key, omitempty); --orchestrator-rules /
# --orchestrator-rules-file write the TOP-LEVEL siblings
# config.orchestratorRules / config.orchestratorRulesFile (empty
# removes the key). "fail_get"/"fail_set" inject failures;
# "get_override"[pid] makes a later `project get` report a doctored
# record (post-restore concurrent-drift simulation for the AC-D1
# read-back check).
FAKE_AO_SCRIPT = """#!/usr/bin/env python3
import json, os, sys

st_path = os.environ["AO_FAKE_STATE"]
with open(st_path) as f:
    st = json.load(f)
with open(st["log"], "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\\n")
args = sys.argv[1:]

def emit(obj):
    print(json.dumps(obj)); sys.exit(0)

def fail(msg, rc=3):
    print(msg, file=sys.stderr); sys.exit(rc)

def save():
    with open(st_path, "w") as f:
        json.dump(st, f)

def opt(name):
    return args[args.index(name) + 1] if name in args else None

if args[:2] == ["project", "get"]:
    if st.get("fail_get"):
        fail("injected get failure", 7)
    p = st.get("get_override", {}).get(args[2])
    if p is None:
        p = st["projects"].get(args[2])
    if p is None:
        fail("project %s not found" % args[2], 3)
    emit({"status": "ok", "project": p})

if args[:2] == ["project", "set-config"]:
    p = st["projects"].get(args[2])
    if p is None:
        fail("project %s not found" % args[2], 3)
    if st.get("fail_set"):
        fail("injected set-config failure", 7)
    cfg = p.setdefault("config", {})
    for flag, key in (("--orchestrator-rules", "orchestratorRules"),
                      ("--orchestrator-rules-file",
                       "orchestratorRulesFile")):
        if flag in args:
            v = args[args.index(flag) + 1]
            if v:
                cfg[key] = v
            else:
                cfg.pop(key, None)
    if "--orchestrator-agent" in args:
        orch = cfg.setdefault("orchestrator", {})
        v = args[args.index("--orchestrator-agent") + 1]
        if v:
            orch["agent"] = v
        else:
            orch.pop("agent", None)
    save()
    emit({"status": "ok"})

fail("unsupported args: %s" % args, 2)
"""


class FakeAo:
    def __init__(self, state_path, log):
        self.state_path = state_path
        self.log = log

    def state(self):
        return json.loads(self.state_path.read_text())

    def save(self, st):
        self.state_path.write_text(json.dumps(st))

    def calls(self):
        if not self.log.exists():
            return []
        return [json.loads(l) for l in
                self.log.read_text().splitlines()]


@pytest.fixture
def fake_ao(tmp_path, monkeypatch):
    script = tmp_path / "fake-ao"
    script.write_text(FAKE_AO_SCRIPT)
    script.chmod(0o755)
    state_path = tmp_path / "ao_state.json"
    log = tmp_path / "ao_calls.log"
    state_path.write_text(json.dumps(
        {"log": str(log), "projects": {}}))
    monkeypatch.setenv("AO_BIN", str(script))
    monkeypatch.setenv("AO_FAKE_STATE", str(state_path))
    return FakeAo(state_path, log)


@pytest.fixture
def rules(monkeypatch):
    """Stand in for the packaged scopepilot/ao_rules.md (parallel task)."""
    monkeypatch.setattr(ao_adapter, "_load_rules", lambda: FAKE_RULES)
    return FAKE_RULES


@pytest.fixture
def data_dir(tmp_path):
    d = tmp_path / "data"
    d.mkdir()
    return str(d)


def add_project(fake, pid, config):
    st = fake.state()
    st["projects"][pid] = {"id": pid, "name": pid,
                           "config": config}
    fake.save(st)


def set_flag(fake, key):
    st = fake.state()
    st[key] = True
    fake.save(st)


def override_get(fake, pid, config):
    """Make subsequent `project get` calls for pid report `config` —
    post-restore concurrent drift for the AC-D1 read-back check."""
    st = fake.state()
    st.setdefault("get_override", {})[pid] = {
        "id": pid, "name": pid, "config": config}
    fake.save(st)


def add_project_record(fake, pid, record):
    """Register a project record VERBATIM (id/name filled in) — for the
    F5 malformed-config shapes where the ``config`` key is absent
    entirely, which ``add_project`` cannot express."""
    st = fake.state()
    st["projects"][pid] = dict(record, id=pid, name=pid)
    fake.save(st)


def override_get_record(fake, pid, record):
    """Like ``override_get`` but stores the record verbatim — a
    read-back with no ``config`` key at all."""
    st = fake.state()
    st.setdefault("get_override", {})[pid] = dict(
        record, id=pid, name=pid)
    fake.save(st)


# Critic-F5 malformed-config shapes: the project record carries no
# usable config object — the key absent entirely, an explicit null, or
# a non-object value. None of these is the empty configuration.
MALFORMED_CONFIG_RECORDS = [
    {},                          # "config" key absent
    {"config": None},            # explicit null
    {"config": "scalar-value"},  # non-object
    {"config": [{"x": 1}]},      # non-object
]


def state_path(data_dir, pid):
    return os.path.join(data_dir, "ao-adapter", pid + ".json")


def read_state(data_dir, pid):
    with open(state_path(data_dir, pid)) as f:
        return json.load(f)


def write_state(data_dir, pid, payload):
    p = state_path(data_dir, pid)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        if isinstance(payload, str):
            f.write(payload)
        else:
            json.dump(payload, f)


# Real-shape prior config: the orchestrator OBJECT carries no rules;
# the rules live at the sibling config.orchestratorRules (byte-exact,
# multi-line, non-ASCII — must round-trip verbatim).
PRIOR_ORCH = {"agent": "devin", "agentConfig": {"x": 1}}
PRIOR_RULES = ("prior orchestrator rules — exact body\n"
               "second prior line αβγ\n")
PRIOR_SNAPSHOT = {"orchestrator": dict(PRIOR_ORCH),
                  "orchestratorRules": PRIOR_RULES}
OTHER_CONFIG = {"worker": {"agent": "devin"}, "customKey": {"keep": 1}}


def prior_config(**extra):
    """A live config carrying the prior orchestrator + prior rules."""
    return dict(OTHER_CONFIG, orchestrator=dict(PRIOR_ORCH),
                orchestratorRules=PRIOR_RULES, **extra)


def installed_config(harness="claude-code", base=None):
    """The live config OUR enable leaves on `base` (default: the prior
    orch + prior rules config): the orchestrator agent swapped to
    `harness` — field flags preserve every other field, including
    agentConfig — and the sibling rules set to the packaged text."""
    cfg = dict(base) if base is not None else prior_config()
    orch = dict(cfg["orchestrator"]) \
        if isinstance(cfg.get("orchestrator"), dict) else {}
    orch["agent"] = harness
    cfg["orchestrator"] = orch
    cfg["orchestratorRules"] = FAKE_RULES
    return cfg


def install_state(fake, pid, harness="claude-code", base=None):
    """Register a project whose live config is our install on `base`."""
    add_project(fake, pid, installed_config(harness, base))


def project_config(fake, pid):
    return fake.state()["projects"][pid]["config"]


# ------------------------------------------------------------- AC-E1


@pytest.mark.unit
def test_e1_enable_snapshots_prior_then_one_set_config(
        fake_ao, rules, data_dir):
    """AC-E1: enable saves the prior snapshot (exact orchestrator +
    sibling rules, absent rulesFile key NOT recorded) at 0600 BEFORE
    the change, then applies exactly one documented set-config."""
    add_project(fake_ao, "p1", prior_config())
    out = ao_adapter.enable(data_dir, "p1", harness="claude-code")
    assert out["enabled"] is True and out["harness"] == "claude-code"
    assert out["state_file"] == state_path(data_dir, "p1")
    assert out["previous"] == PRIOR_SNAPSHOT
    assert fake_ao.calls() == [
        ["project", "get", "p1", "--json"],
        ["project", "set-config", "p1",
         "--orchestrator-agent", "claude-code",
         "--orchestrator-rules", FAKE_RULES]]
    # prior snapshot saved verbatim (exact JSON), mode 0600
    assert read_state(data_dir, "p1") == PRIOR_SNAPSHOT
    mode = stat.S_IMODE(os.stat(state_path(data_dir, "p1")).st_mode)
    assert mode == 0o600
    live = project_config(fake_ao, "p1")
    assert live["orchestrator"]["agent"] == "claude-code"
    assert live["orchestratorRules"] == FAKE_RULES
    assert live["customKey"] == {"keep": 1}  # fields not owned preserved


@pytest.mark.unit
def test_e1_enable_absent_prior_fields_snapshot_omits_keys(
        fake_ao, rules, data_dir):
    """AC-E1: a project with no orchestrator config snapshots
    ``{"orchestrator": null}`` with NO sibling keys — absent must stay
    distinguishable from an explicitly empty prior."""
    add_project(fake_ao, "p1", dict(OTHER_CONFIG))
    ao_adapter.enable(data_dir, "p1", harness="codex")
    assert read_state(data_dir, "p1") == {"orchestrator": None}
    assert fake_ao.calls()[1] == [
        "project", "set-config", "p1",
        "--orchestrator-agent", "codex",
        "--orchestrator-rules", FAKE_RULES]


@pytest.mark.unit
def test_e1_enable_preserves_empty_vs_absent_sibling_keys(
        fake_ao, rules, data_dir):
    """AC-E1: an explicitly EMPTY prior orchestratorRules is recorded
    under its own key, while a key absent from the live config stays
    absent from the snapshot — empty and absent are different priors."""
    add_project(fake_ao, "p1", dict(OTHER_CONFIG,
                                    orchestrator=dict(PRIOR_ORCH),
                                    orchestratorRules=""))
    ao_adapter.enable(data_dir, "p1", harness="claude-code")
    assert read_state(data_dir, "p1") == {
        "orchestrator": PRIOR_ORCH, "orchestratorRules": ""}


@pytest.mark.unit
def test_e1_enable_refuses_when_rules_file_set_no_state_no_change(
        fake_ao, rules, data_dir):
    """AC-E1 safeguard (D-171): a project with
    config.orchestratorRulesFile set is refused — the adapter can
    neither replace nor restore that independent field — with NO saved
    state and NO AO write (the single call is the read-only get)."""
    add_project(fake_ao, "p1",
                prior_config(orchestratorRulesFile="/etc/ao/rules.md"))
    with pytest.raises(ScopePilotError,
                       match="orchestratorRulesFile"):
        ao_adapter.enable(data_dir, "p1", harness="claude-code")
    assert fake_ao.calls() == [["project", "get", "p1", "--json"]]
    assert not os.path.exists(state_path(data_dir, "p1"))
    # the live config was not touched
    cfg = project_config(fake_ao, "p1")
    assert cfg["orchestratorRulesFile"] == "/etc/ao/rules.md"
    assert cfg["orchestratorRules"] == PRIOR_RULES


@pytest.mark.unit
def test_e1_enable_allows_empty_rules_file_value(
        fake_ao, rules, data_dir):
    """AC-E1: an explicitly empty orchestratorRulesFile is the same as
    absent under omitempty — enable proceeds and records the key."""
    add_project(fake_ao, "p1",
                prior_config(orchestratorRulesFile=""))
    ao_adapter.enable(data_dir, "p1", harness="claude-code")
    assert read_state(data_dir, "p1")["orchestratorRulesFile"] == ""


@pytest.mark.unit
@pytest.mark.parametrize("bad_config", [
    dict(OTHER_CONFIG, orchestrator="string-not-object"),
    dict(OTHER_CONFIG, orchestrator={"agent": 7}),
    dict(OTHER_CONFIG, orchestrator=dict(PRIOR_ORCH),
         orchestratorRules={"x": 1}),
    dict(OTHER_CONFIG, orchestratorRulesFile=["/a"]),
])
def test_e1_enable_refuses_non_roundtrippable_fields(
        fake_ao, rules, data_dir, bad_config):
    """AC-E1 safeguard: a prior field the documented flags could never
    restore (non-object orchestrator, non-string agent/rules/rulesFile)
    refuses BEFORE the save — no state file, no AO write."""
    add_project(fake_ao, "p1", bad_config)
    with pytest.raises(ScopePilotError):
        ao_adapter.enable(data_dir, "p1", harness="claude-code")
    assert fake_ao.calls() == [["project", "get", "p1", "--json"]]
    assert not os.path.exists(state_path(data_dir, "p1"))


@pytest.mark.unit
@pytest.mark.parametrize("record", MALFORMED_CONFIG_RECORDS)
def test_e1_enable_refuses_missing_null_nonobject_config(
        fake_ao, rules, data_dir, record):
    """AC-E1 fail-closed (critic F5): a project record whose ``config``
    key is absent, null or non-object is NOT the empty configuration —
    enable refuses BEFORE saving a snapshot or writing AO, so a
    fabricated ``{}`` prior can never be recorded (a later disable
    would "restore" it and destroy the real config)."""
    add_project_record(fake_ao, "p1", record)
    with pytest.raises(ScopePilotError, match="config"):
        ao_adapter.enable(data_dir, "p1", harness="claude-code")
    assert fake_ao.calls() == [["project", "get", "p1", "--json"]]
    assert not os.path.exists(state_path(data_dir, "p1"))


@pytest.mark.unit
def test_e1_enable_refuses_unknown_harness_no_ao_call(
        fake_ao, rules, data_dir):
    """AC-E1: a harness outside claude-code|codex is refused before any
    AO call."""
    add_project(fake_ao, "p1", prior_config())
    with pytest.raises(ScopePilotError, match="unknown AO orchestrator"):
        ao_adapter.enable(data_dir, "p1", harness="devin")
    assert fake_ao.calls() == []
    assert not os.path.exists(state_path(data_dir, "p1"))


@pytest.mark.unit
def test_e1_enable_refuses_existing_state_and_preserves_it(
        fake_ao, rules, data_dir):
    """AC-E1: a saved prior state refuses the enable — the original
    backup is never overwritten, and no AO call is made."""
    add_project(fake_ao, "p1", prior_config())
    write_state(data_dir, "p1", {"orchestrator": {"agent": "orig"}})
    with pytest.raises(Conflict, match="already exists"):
        ao_adapter.enable(data_dir, "p1", harness="claude-code")
    assert fake_ao.calls() == []
    assert read_state(data_dir, "p1") == {"orchestrator":
                                        {"agent": "orig"}}


@pytest.mark.unit
def test_e1_save_state_claim_is_atomic_and_keeps_prior(
        fake_ao, rules, data_dir, monkeypatch):
    """AC-E1 safeguard: the exclusive link claim fails EEXIST instead of
    overwriting — a state file landing between the early check and the
    save still wins, and its prior content is preserved."""
    add_project(fake_ao, "p1", prior_config())
    real_save = ao_adapter._save_state

    def racing_save(state_dir, path, snap):
        write_state(data_dir, "p1", {"orchestrator": {"agent": "raced"}})
        return real_save(state_dir, path, snap)

    monkeypatch.setattr(ao_adapter, "_save_state", racing_save)
    with pytest.raises(Conflict):
        ao_adapter.enable(data_dir, "p1", harness="claude-code")
    assert read_state(data_dir, "p1") == {"orchestrator":
                                        {"agent": "raced"}}


@pytest.mark.unit
def test_e1_enable_failed_get_saves_nothing(fake_ao, rules, data_dir):
    """AC-E1: a failed `project get` refuses — no state file, no
    set-config."""
    add_project(fake_ao, "p1", dict(OTHER_CONFIG))
    set_flag(fake_ao, "fail_get")
    with pytest.raises(ScopePilotError):
        ao_adapter.enable(data_dir, "p1", harness="claude-code")
    assert fake_ao.calls() == [["project", "get", "p1", "--json"]]
    assert not os.path.exists(state_path(data_dir, "p1"))
    # an unknown project fails the same way
    with pytest.raises(ScopePilotError):
        ao_adapter.enable(data_dir, "missing", harness="claude-code")
    assert not os.path.exists(state_path(data_dir, "missing"))


@pytest.mark.unit
def test_e1_enable_set_config_failure_keeps_state_and_reports_path(
        fake_ao, rules, data_dir):
    """AC-E1: a failure after the save leaves the prior-state file in
    place and the error reports its location."""
    add_project(fake_ao, "p1", prior_config())
    set_flag(fake_ao, "fail_set")
    with pytest.raises(ScopePilotError) as ei:
        ao_adapter.enable(data_dir, "p1", harness="claude-code")
    path = state_path(data_dir, "p1")
    assert path in str(ei.value)
    assert read_state(data_dir, "p1") == PRIOR_SNAPSHOT


@pytest.mark.unit
def test_e1_enable_unclassified_set_config_error_reports_path(
        fake_ao, rules, data_dir, monkeypatch):
    """AC-E1: even a failure run_ao did not classify (a non-
    ScopePilotError escaping the seam) after the save leaves the
    prior-state file in place and reports its location."""
    add_project(fake_ao, "p1", prior_config())
    real_run_ao = ao_adapter.run_ao

    def flaky(argv, **kw):
        if argv[1] == "set-config":
            raise ValueError("boom")
        return real_run_ao(argv, **kw)

    monkeypatch.setattr(ao_adapter, "run_ao", flaky)
    with pytest.raises(ScopePilotError) as ei:
        ao_adapter.enable(data_dir, "p1", harness="claude-code")
    path = state_path(data_dir, "p1")
    assert path in str(ei.value)
    assert "boom" in str(ei.value)
    assert read_state(data_dir, "p1") == PRIOR_SNAPSHOT


@pytest.mark.unit
@pytest.mark.parametrize("pid", ["../escape", "a/b", "..", "a\\b", ""])
def test_e1_enable_rejects_traversal_project_id(fake_ao, rules,
                                                data_dir, pid):
    """AC-E1 safeguard: a project id that could escape the state dir is
    refused before any AO call or file write."""
    with pytest.raises(ScopePilotError, match="invalid AO project id"):
        ao_adapter.enable(data_dir, pid, harness="claude-code")
    assert fake_ao.calls() == []
    assert not os.path.exists(
        os.path.join(data_dir, "escape.json"))


@pytest.mark.unit
def test_e1_enable_missing_packaged_rules_fails_before_save(
        fake_ao, data_dir, monkeypatch):
    """AC-E1/E2 seam: without the packaged ao_rules.md the enable fails
    on the local precondition — no AO call, no save, no mutation."""
    add_project(fake_ao, "p1", prior_config())
    monkeypatch.setattr(
        ao_adapter, "_load_rules",
        lambda: (_ for _ in ()).throw(
            ScopePilotError("packaged rules ao_rules.md not found")))
    with pytest.raises(ScopePilotError, match="ao_rules.md"):
        ao_adapter.enable(data_dir, "p1", harness="claude-code")
    assert fake_ao.calls() == []
    assert not os.path.exists(state_path(data_dir, "p1"))


# ------------------------------------------------------------- AC-D1


@pytest.mark.unit
def test_d1_disable_restores_exact_prior_then_deletes_state(
        fake_ao, data_dir):
    """AC-D1: disable restores the recorded agent and BYTE-EXACT prior
    rules (multi-line, non-ASCII) in one set-config, verifies the
    read-back, then deletes the state file."""
    install_state(fake_ao, "p1")
    write_state(data_dir, "p1", dict(PRIOR_SNAPSHOT))
    out = ao_adapter.disable(data_dir, "p1")
    assert out["enabled"] is False
    assert out["restored"] == {"agent": "devin", "rules": PRIOR_RULES}
    assert fake_ao.calls() == [
        ["project", "set-config", "p1",
         "--orchestrator-agent", "devin",
         "--orchestrator-rules", PRIOR_RULES],
        ["project", "get", "p1", "--json"]]  # the read-back check
    assert not os.path.exists(state_path(data_dir, "p1"))
    live = project_config(fake_ao, "p1")
    assert live["orchestrator"] == PRIOR_ORCH
    assert live["orchestratorRules"] == PRIOR_RULES
    assert live["customKey"] == {"keep": 1}


@pytest.mark.unit
@pytest.mark.parametrize("snap_rules", ["absent", "empty"])
def test_d1_disable_absent_prior_rules_sends_empty(
        fake_ao, data_dir, snap_rules):
    """AC-D1: an absent prior rules key (or an explicitly empty one)
    is restored as the empty string, and a read-back that dropped the
    key (omitempty) is accepted — the state file is deleted."""
    install_state(fake_ao, "p1")
    snap = {"orchestrator": dict(PRIOR_ORCH)}
    if snap_rules == "empty":
        snap["orchestratorRules"] = ""
    write_state(data_dir, "p1", snap)
    ao_adapter.disable(data_dir, "p1")
    assert fake_ao.calls() == [
        ["project", "set-config", "p1",
         "--orchestrator-agent", "devin",
         "--orchestrator-rules", ""],
        ["project", "get", "p1", "--json"]]
    assert "orchestratorRules" not in project_config(fake_ao, "p1")
    assert not os.path.exists(state_path(data_dir, "p1"))


@pytest.mark.unit
def test_d1_disable_absent_rules_accepts_empty_readback(
        fake_ao, data_dir):
    """AC-D1: an absent prior rules value also accepts a live read-back
    reporting the field as an explicit empty string."""
    install_state(fake_ao, "p1")
    write_state(data_dir, "p1", {"orchestrator": dict(PRIOR_ORCH)})
    override_get(fake_ao, "p1", dict(
        OTHER_CONFIG, orchestrator=dict(PRIOR_ORCH),
        orchestratorRules=""))
    ao_adapter.disable(data_dir, "p1")
    assert not os.path.exists(state_path(data_dir, "p1"))


@pytest.mark.unit
def test_d1_disable_absent_orchestrator_restores_empty_agent(
        fake_ao, data_dir):
    """AC-D1: a null prior orchestrator restores an empty agent; a
    read-back showing the always-serialized empty orchestrator struct
    (no fields) is accepted."""
    install_state(fake_ao, "p1", base=dict(OTHER_CONFIG))
    write_state(data_dir, "p1",
                {"orchestrator": None,
                 "orchestratorRules": "earlier rules"})
    ao_adapter.disable(data_dir, "p1")
    assert fake_ao.calls() == [
        ["project", "set-config", "p1",
         "--orchestrator-agent", "",
         "--orchestrator-rules", "earlier rules"],
        ["project", "get", "p1", "--json"]]
    live = project_config(fake_ao, "p1")
    assert live["orchestrator"] == {}  # agent "" dropped by omitempty
    assert live["orchestratorRules"] == "earlier rules"
    assert not os.path.exists(state_path(data_dir, "p1"))


@pytest.mark.unit
def test_d1_disable_snapshot_rules_file_still_matching_ok(
        fake_ao, data_dir):
    """AC-D1: a snapshot carrying orchestratorRulesFile (foreign/manual
    state — enable never creates one) restores agent+rules via the two
    documented flags only; the read-back must show the SAME rulesFile
    untouched before the backup is released."""
    install_state(fake_ao, "p1",
                  base=prior_config(
                      orchestratorRulesFile="/etc/ao/rules.md"))
    write_state(data_dir, "p1", {
        "orchestrator": dict(PRIOR_ORCH),
        "orchestratorRules": PRIOR_RULES,
        "orchestratorRulesFile": "/etc/ao/rules.md"})
    ao_adapter.disable(data_dir, "p1")
    # only the two documented flags were sent — never rules-file
    assert fake_ao.calls()[0] == [
        "project", "set-config", "p1",
        "--orchestrator-agent", "devin",
        "--orchestrator-rules", PRIOR_RULES]
    live = project_config(fake_ao, "p1")
    assert live["orchestratorRulesFile"] == "/etc/ao/rules.md"
    assert not os.path.exists(state_path(data_dir, "p1"))


@pytest.mark.unit
@pytest.mark.parametrize("bad_live", [
    # restored rules differ from the snapshot
    dict(OTHER_CONFIG, orchestrator=dict(PRIOR_ORCH),
         orchestratorRules="tampered rules"),
    # restored rules key vanished entirely
    dict(OTHER_CONFIG, orchestrator=dict(PRIOR_ORCH)),
    # the orchestrator object drifted (agentConfig lost)
    dict(OTHER_CONFIG, orchestrator={"agent": "devin"},
         orchestratorRules=PRIOR_RULES),
    # a rules file appeared after restore that the snapshot never had
    dict(OTHER_CONFIG, orchestrator=dict(PRIOR_ORCH),
         orchestratorRules=PRIOR_RULES,
         orchestratorRulesFile="/etc/evil.md"),
])
def test_d1_disable_readback_mismatch_keeps_backup(
        fake_ao, data_dir, bad_live):
    """AC-D1 verification: the restore set-config succeeds but the live
    read-back does NOT match the snapshot (rules changed, rules
    vanished, orchestrator drifted, rulesFile appeared) → error naming
    the state file, and the backup is KEPT for retry/repair."""
    install_state(fake_ao, "p1")
    write_state(data_dir, "p1", dict(PRIOR_SNAPSHOT))
    override_get(fake_ao, "p1", bad_live)
    with pytest.raises(ScopePilotError) as ei:
        ao_adapter.disable(data_dir, "p1")
    path = state_path(data_dir, "p1")
    assert path in str(ei.value)
    assert read_state(data_dir, "p1") == PRIOR_SNAPSHOT


@pytest.mark.unit
def test_d1_disable_snapshot_rules_file_drift_keeps_backup(
        fake_ao, data_dir):
    """AC-D1 verification: a rulesFile the snapshot recorded but the
    live config lost (or changed) is a mismatch too — the adapter
    never wrote it, so drift means external change; backup kept."""
    install_state(fake_ao, "p1")
    write_state(data_dir, "p1", {
        "orchestrator": dict(PRIOR_ORCH),
        "orchestratorRules": PRIOR_RULES,
        "orchestratorRulesFile": "/etc/ao/rules.md"})
    # live read-back: rulesFile silently gone
    override_get(fake_ao, "p1", dict(
        OTHER_CONFIG, orchestrator=dict(PRIOR_ORCH),
        orchestratorRules=PRIOR_RULES))
    with pytest.raises(ScopePilotError) as ei:
        ao_adapter.disable(data_dir, "p1")
    assert state_path(data_dir, "p1") in str(ei.value)
    assert read_state(data_dir, "p1")["orchestratorRulesFile"] == \
        "/etc/ao/rules.md"


@pytest.mark.unit
def test_d1_disable_readback_get_failure_keeps_backup(
        fake_ao, data_dir):
    """AC-D1: a restore whose read-back `project get` fails can never
    be confirmed — the backup is KEPT and the error reports where."""
    install_state(fake_ao, "p1")
    write_state(data_dir, "p1", dict(PRIOR_SNAPSHOT))
    # set-config succeeds (applied to stored state); the get fails
    set_flag(fake_ao, "fail_get")
    with pytest.raises(ScopePilotError) as ei:
        ao_adapter.disable(data_dir, "p1")
    path = state_path(data_dir, "p1")
    assert path in str(ei.value)
    assert read_state(data_dir, "p1") == PRIOR_SNAPSHOT
    assert fake_ao.calls() == [
        ["project", "set-config", "p1",
         "--orchestrator-agent", "devin",
         "--orchestrator-rules", PRIOR_RULES],
        ["project", "get", "p1", "--json"]]


@pytest.mark.unit
@pytest.mark.parametrize("record", MALFORMED_CONFIG_RECORDS)
def test_d1_disable_invalid_readback_config_keeps_backup(
        fake_ao, data_dir, record):
    """AC-D1 fail-closed (critic F5): a post-restore read-back whose
    ``config`` is absent, null or non-object can never confirm the
    restore — the backup is KEPT and the error names it."""
    install_state(fake_ao, "p1")
    write_state(data_dir, "p1", dict(PRIOR_SNAPSHOT))
    override_get_record(fake_ao, "p1", record)
    with pytest.raises(ScopePilotError) as ei:
        ao_adapter.disable(data_dir, "p1")
    path = state_path(data_dir, "p1")
    assert path in str(ei.value)
    assert read_state(data_dir, "p1") == PRIOR_SNAPSHOT


@pytest.mark.unit
@pytest.mark.parametrize("record", MALFORMED_CONFIG_RECORDS)
def test_d1_disable_invalid_readback_empty_snapshot_keeps_backup(
        fake_ao, data_dir, record):
    """AC-D1 fail-closed (critic F5): even when the saved snapshot is
    effectively EMPTY (``{"orchestrator": null}``, no rules keys — a
    ``{}`` live config would satisfy the field comparisons), a
    malformed read-back config is not a match: the backup is kept and
    never released on an unverifiable restore."""
    install_state(fake_ao, "p1", base=dict(OTHER_CONFIG))
    write_state(data_dir, "p1", {"orchestrator": None})
    override_get_record(fake_ao, "p1", record)
    with pytest.raises(ScopePilotError) as ei:
        ao_adapter.disable(data_dir, "p1")
    path = state_path(data_dir, "p1")
    assert path in str(ei.value)
    assert read_state(data_dir, "p1") == {"orchestrator": None}


@pytest.mark.unit
def test_d1_disable_without_saved_state_makes_no_ao_call(
        fake_ao, data_dir):
    """AC-D1: no saved state → refusal, and NO AO call at all."""
    add_project(fake_ao, "p1", prior_config())
    with pytest.raises(Conflict, match="nothing to restore"):
        ao_adapter.disable(data_dir, "p1")
    assert fake_ao.calls() == []


@pytest.mark.unit
def test_d1_disable_set_config_failure_keeps_state(
        fake_ao, data_dir):
    """AC-D1: the state file is deleted only after a verified restore;
    a failed set-config keeps it for retry and reports the path."""
    install_state(fake_ao, "p1")
    write_state(data_dir, "p1", dict(PRIOR_SNAPSHOT))
    set_flag(fake_ao, "fail_set")
    with pytest.raises(ScopePilotError) as ei:
        ao_adapter.disable(data_dir, "p1")
    assert state_path(data_dir, "p1") in str(ei.value)
    assert read_state(data_dir, "p1") == PRIOR_SNAPSHOT


@pytest.mark.unit
def test_d1_disable_corrupt_state_refuses_before_ao_call(
        fake_ao, data_dir):
    """AC-D1 safeguard: an unreadable state file fails before any AO
    call so the only copy of the original config is never destroyed."""
    install_state(fake_ao, "p1")
    write_state(data_dir, "p1", "{not json")
    with pytest.raises(ScopePilotError, match="cannot read"):
        ao_adapter.disable(data_dir, "p1")
    assert fake_ao.calls() == []


@pytest.mark.unit
@pytest.mark.parametrize("payload", [
    "scalar", 42, True, ["orchestrator"],
    {"agent": "devin", "rules": "flat legacy shape"},
    {"orchestratorRules": "rules only, no orchestrator key"},
    {"orchestrator": "not-an-object"},
    {"orchestrator": {"agent": 7}},
    {"orchestrator": {}, "orchestratorRules": {"x": 1}},
    {"orchestrator": None, "orchestratorRulesFile": 5},
])
def test_d1_disable_invalid_saved_state_fails_closed(
        fake_ao, data_dir, payload):
    """AC-D1 safeguard: a saved state that is not the recorded snapshot
    object — no "orchestrator" key, a flat legacy shape, or non-string
    fields — refuses BEFORE any AO call instead of substituting
    invented values; the file is kept unchanged for manual repair."""
    install_state(fake_ao, "p1")
    write_state(data_dir, "p1", payload)
    with pytest.raises(ScopePilotError,
                       match="saved orchestrator state"):
        ao_adapter.disable(data_dir, "p1")
    assert fake_ao.calls() == []
    raw = Path(state_path(data_dir, "p1")).read_text()
    assert raw == payload if isinstance(payload, str) \
        else json.loads(raw) == payload


@pytest.mark.unit
@pytest.mark.parametrize("pid", ["../escape", "a/b", ".."])
def test_d1_disable_rejects_traversal_project_id(fake_ao, data_dir,
                                                 pid):
    with pytest.raises(ScopePilotError, match="invalid AO project id"):
        ao_adapter.disable(data_dir, pid)
    assert fake_ao.calls() == []


# ------------------------------------------------------------- AC-S1


@pytest.mark.unit
def test_s1_status_enabled(fake_ao, rules, data_dir):
    """AC-S1: saved state + live SIBLING rules carrying the version
    marker → 'enabled'; read-only (a single project get)."""
    install_state(fake_ao, "p1")
    write_state(data_dir, "p1", dict(PRIOR_SNAPSHOT))
    assert ao_adapter.status(data_dir, "p1") == "enabled"
    assert fake_ao.calls() == [["project", "get", "p1", "--json"]]


@pytest.mark.unit
def test_s1_status_disabled(fake_ao, rules, data_dir):
    """AC-S1: no saved state and no rules marker → 'disabled'."""
    add_project(fake_ao, "p1", prior_config())
    assert ao_adapter.status(data_dir, "p1") == "disabled"


@pytest.mark.unit
def test_s1_status_drifted_saved_without_marker(fake_ao, rules,
                                                data_dir):
    """AC-S1: saved state but the live sibling rules lost the marker
    (external change) → 'drifted'."""
    add_project(fake_ao, "p1", dict(
        OTHER_CONFIG,
        orchestrator={"agent": "claude-code", "agentConfig": {}},
        orchestratorRules="someone else's rules"))
    write_state(data_dir, "p1", dict(PRIOR_SNAPSHOT))
    assert ao_adapter.status(data_dir, "p1") == "drifted"


@pytest.mark.unit
def test_s1_status_reverse_drift_rules_reverted_to_prior(
        fake_ao, rules, data_dir):
    """AC-S1 reverse drift: the live config was reverted EXTERNALLY to
    exactly the snapshotted prior (agent and rules) while the state
    file remains — still 'drifted', never 'enabled' or 'disabled'."""
    add_project(fake_ao, "p1", prior_config())  # == the prior snapshot
    write_state(data_dir, "p1", dict(PRIOR_SNAPSHOT))
    assert ao_adapter.status(data_dir, "p1") == "drifted"


@pytest.mark.unit
def test_s1_status_drifted_marker_without_saved(fake_ao, rules,
                                                data_dir):
    """AC-S1: the marker present in live sibling rules without any
    saved state (enabled outside the adapter) → 'drifted'."""
    install_state(fake_ao, "p1")  # live rules carry the marker
    assert ao_adapter.status(data_dir, "p1") == "drifted"


@pytest.mark.unit
def test_s1_status_drifted_when_orchestrator_removed(
        fake_ao, rules, data_dir):
    """AC-S1: saved state with no live orchestrator block and no
    sibling rules → 'drifted'."""
    add_project(fake_ao, "p1", dict(OTHER_CONFIG))
    write_state(data_dir, "p1", dict(PRIOR_SNAPSHOT))
    assert ao_adapter.status(data_dir, "p1") == "drifted"


@pytest.mark.unit
def test_s1_status_marker_in_nested_rules_field_is_not_ours(
        fake_ao, rules, data_dir):
    """AC-S1 (critic F2): a marker found at the OLD nested
    ``config.orchestrator.rules`` location while the real sibling
    field is absent does NOT count as our install."""
    add_project(fake_ao, "p1", dict(
        OTHER_CONFIG,
        orchestrator={"agent": "claude-code",
                      "agentConfig": {},
                      "rules": FAKE_RULES}))  # nested — never our write
    assert ao_adapter.status(data_dir, "p1") == "disabled"
    write_state(data_dir, "p1", dict(PRIOR_SNAPSHOT))
    assert ao_adapter.status(data_dir, "p1") == "drifted"


@pytest.mark.unit
@pytest.mark.parametrize("live_rules", [
    "scopepilot-rules-version: 2\n",   # a different version
    "scopepilot-rules-version:\n",     # the bare prefix
    "scopepilot-rules-version: 10\n",  # a longer version number
    "scopepilot-rules-version:1\n",    # missing space
    "note: scopepilot-rules-version: 1\n",  # marker in a longer line
])
def test_s1_status_marker_requires_exact_version_line(
        fake_ao, rules, data_dir, live_rules):
    """AC-S1: only the packaged rules' exact marker line counts —
    anything merely carrying the ``scopepilot-rules-version:`` prefix
    is not 'enabled': drifted with saved state, disabled without."""
    add_project(fake_ao, "p1", dict(
        OTHER_CONFIG,
        orchestrator={"agent": "claude-code", "agentConfig": {}},
        orchestratorRules=live_rules))
    write_state(data_dir, "p1", dict(PRIOR_SNAPSHOT))
    assert ao_adapter.status(data_dir, "p1") == "drifted"
    os.remove(state_path(data_dir, "p1"))
    assert ao_adapter.status(data_dir, "p1") == "disabled"


# ------------------------------------------- CLI integration (fake ao)


@pytest.mark.integration
def test_e1_cli_enable_writes_state_and_report(
        fake_ao, rules, data_dir, capsys):
    """AC-E1 through the real CLI: `scopepilot --data-dir D ao enable
    p1 --harness claude-code` exits 0, prints the report JSON and
    records the documented argv."""
    add_project(fake_ao, "p1", prior_config())
    rc = cli.main(["--data-dir", data_dir,
                   "ao", "enable", "p1", "--harness", "claude-code"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["enabled"] is True
    assert out["state_file"] == state_path(data_dir, "p1")
    assert read_state(data_dir, "p1") == PRIOR_SNAPSHOT
    assert fake_ao.calls()[-1] == [
        "project", "set-config", "p1",
        "--orchestrator-agent", "claude-code",
        "--orchestrator-rules", FAKE_RULES]


@pytest.mark.integration
def test_e1_cli_enable_rules_file_project_refused(
        fake_ao, rules, data_dir, capsys):
    """AC-E1 through the CLI: a project with orchestratorRulesFile set
    exits 2 naming the field — no state file, no AO write."""
    add_project(fake_ao, "p1",
                prior_config(orchestratorRulesFile="/etc/ao/rules.md"))
    assert cli.main(["--data-dir", data_dir,
                     "ao", "enable", "p1",
                     "--harness", "claude-code"]) == 2
    assert "orchestratorRulesFile" in capsys.readouterr().err
    assert fake_ao.calls() == [["project", "get", "p1", "--json"]]
    assert not os.path.exists(state_path(data_dir, "p1"))


@pytest.mark.integration
def test_cli_enable_disable_status_cycle_restores_byte_exact_rules(
        fake_ao, rules, data_dir, capsys):
    """AC-E1/D1/S1 end-to-end at the real AO shape: enable → status
    'enabled' → disable restores the BYTE-EXACT prior sibling rules
    (unicode body) and orchestrator → status 'disabled'."""
    add_project(fake_ao, "p1", prior_config())
    assert cli.main(["--data-dir", data_dir,
                     "ao", "enable", "p1",
                     "--harness", "claude-code"]) == 0
    capsys.readouterr()
    live = project_config(fake_ao, "p1")
    assert live["orchestratorRules"] == FAKE_RULES
    assert cli.main(["--data-dir", data_dir,
                     "ao", "status", "p1"]) == 0
    assert capsys.readouterr().out.strip() == "enabled"
    assert cli.main(["--data-dir", data_dir,
                     "ao", "disable", "p1"]) == 0
    capsys.readouterr()
    assert not os.path.exists(state_path(data_dir, "p1"))
    assert cli.main(["--data-dir", data_dir,
                     "ao", "status", "p1"]) == 0
    assert capsys.readouterr().out.strip() == "disabled"
    live = project_config(fake_ao, "p1")
    assert live["orchestrator"] == PRIOR_ORCH
    assert live["orchestratorRules"] == PRIOR_RULES  # byte-exact


@pytest.mark.integration
def test_cli_cycle_absent_prior_rules_removes_sibling_key(
        fake_ao, rules, data_dir, capsys):
    """Absent-prior round trip through the CLI: disable restores the
    agent and REMOVES config.orchestratorRules entirely (omitempty)."""
    add_project(fake_ao, "p1",
                dict(OTHER_CONFIG, orchestrator=dict(PRIOR_ORCH)))
    assert cli.main(["--data-dir", data_dir,
                     "ao", "enable", "p1",
                     "--harness", "codex"]) == 0
    capsys.readouterr()
    assert read_state(data_dir, "p1") == {"orchestrator": PRIOR_ORCH}
    assert cli.main(["--data-dir", data_dir,
                     "ao", "disable", "p1"]) == 0
    capsys.readouterr()
    live = project_config(fake_ao, "p1")
    assert live["orchestrator"] == PRIOR_ORCH
    assert live.get("orchestratorRules") in (None, "")


@pytest.mark.integration
def test_d1_cli_disable_readback_mismatch_keeps_state(
        fake_ao, rules, data_dir, capsys):
    """AC-D1 through the CLI: a post-restore read-back that doesn't
    match the snapshot exits 2 naming the state file — backup kept."""
    install_state(fake_ao, "p1")
    write_state(data_dir, "p1", dict(PRIOR_SNAPSHOT))
    override_get(fake_ao, "p1", dict(
        OTHER_CONFIG, orchestrator=dict(PRIOR_ORCH),
        orchestratorRules="concurrent drift"))
    assert cli.main(["--data-dir", data_dir,
                     "ao", "disable", "p1"]) == 2
    err = capsys.readouterr().err
    assert "verification failed" in err
    assert state_path(data_dir, "p1") in err
    assert read_state(data_dir, "p1") == PRIOR_SNAPSHOT


@pytest.mark.integration
@pytest.mark.parametrize("record", MALFORMED_CONFIG_RECORDS)
def test_e1_cli_enable_malformed_config_exits_2_no_state(
        fake_ao, rules, data_dir, capsys, record):
    """AC-E1 fail-closed through the CLI (critic F5): a missing, null
    or non-object project config exits 2 — no snapshot, no AO write."""
    add_project_record(fake_ao, "p1", record)
    assert cli.main(["--data-dir", data_dir,
                     "ao", "enable", "p1",
                     "--harness", "claude-code"]) == 2
    assert "config" in capsys.readouterr().err
    assert fake_ao.calls() == [["project", "get", "p1", "--json"]]
    assert not os.path.exists(state_path(data_dir, "p1"))


@pytest.mark.integration
@pytest.mark.parametrize("record", MALFORMED_CONFIG_RECORDS)
def test_d1_cli_disable_malformed_readback_keeps_backup(
        fake_ao, data_dir, capsys, record):
    """AC-D1 fail-closed through the CLI (critic F5): a malformed
    read-back config exits 2 naming the backup — kept even with an
    effectively empty snapshot."""
    install_state(fake_ao, "p1", base=dict(OTHER_CONFIG))
    write_state(data_dir, "p1", {"orchestrator": None})
    override_get_record(fake_ao, "p1", record)
    assert cli.main(["--data-dir", data_dir,
                     "ao", "disable", "p1"]) == 2
    err = capsys.readouterr().err
    assert state_path(data_dir, "p1") in err
    assert read_state(data_dir, "p1") == {"orchestrator": None}


@pytest.mark.integration
def test_s1_cli_status_reverse_drift_word(fake_ao, rules, data_dir,
                                          capsys):
    """AC-S1 reverse drift through the CLI: live config externally
    reverted to the prior while the state file remains → 'drifted'."""
    add_project(fake_ao, "p1", prior_config())
    write_state(data_dir, "p1", dict(PRIOR_SNAPSHOT))
    assert cli.main(["--data-dir", data_dir,
                     "ao", "status", "p1"]) == 0
    assert capsys.readouterr().out.strip() == "drifted"


@pytest.mark.integration
def test_cli_data_dir_after_subcommand(fake_ao, rules, data_dir,
                                       capsys):
    """--data-dir is accepted after the subcommand as well as in the
    global position."""
    add_project(fake_ao, "p1", prior_config())
    assert cli.main(["ao", "enable", "p1",
                     "--harness", "claude-code",
                     "--data-dir", data_dir]) == 0
    capsys.readouterr()
    assert os.path.exists(state_path(data_dir, "p1"))
    # global position still works
    assert cli.main(["--data-dir", data_dir,
                     "ao", "status", "p1"]) == 0
    assert capsys.readouterr().out.strip() == "enabled"
    # and after the subcommand for disable
    assert cli.main(["ao", "disable", "p1",
                     "--data-dir", data_dir]) == 0
    assert not os.path.exists(state_path(data_dir, "p1"))


@pytest.mark.integration
def test_cli_enable_unknown_harness_argparse_rejects(
        fake_ao, rules, data_dir):
    """AC-E1: an unknown harness is rejected by the CLI (argparse exit
    2) before the adapter or AO run."""
    add_project(fake_ao, "p1", dict(OTHER_CONFIG))
    with pytest.raises(SystemExit) as ei:
        cli.main(["--data-dir", data_dir,
                  "ao", "enable", "p1", "--harness", "devin"])
    assert ei.value.code == 2
    assert fake_ao.calls() == []


@pytest.mark.integration
def test_d1_cli_disable_without_state_exits_2_no_ao_call(
        fake_ao, data_dir, capsys):
    """AC-D1 through the CLI: no saved state → error exit 2, no AO
    call."""
    add_project(fake_ao, "p1", prior_config())
    assert cli.main(["--data-dir", data_dir,
                     "ao", "disable", "p1"]) == 2
    assert "nothing to restore" in capsys.readouterr().err
    assert fake_ao.calls() == []


@pytest.mark.integration
def test_s1_cli_status_prints_state_word(fake_ao, rules, data_dir,
                                         capsys):
    """AC-S1 through the CLI: `ao status` prints the bare state word
    and stays read-only."""
    install_state(fake_ao, "p1")
    write_state(data_dir, "p1", dict(PRIOR_SNAPSHOT))
    assert cli.main(["--data-dir", data_dir,
                     "ao", "status", "p1"]) == 0
    assert capsys.readouterr().out.strip() == "enabled"
    assert fake_ao.calls() == [["project", "get", "p1", "--json"]]


@pytest.mark.integration
def test_s1_cli_status_version_2_rules_print_drifted(
        fake_ao, rules, data_dir, capsys):
    """AC-S1 through the CLI: live sibling rules carrying only a
    different marker version are not 'enabled' — status prints
    'drifted'."""
    add_project(fake_ao, "p1", dict(
        OTHER_CONFIG,
        orchestrator={"agent": "claude-code", "agentConfig": {}},
        orchestratorRules="scopepilot-rules-version: 2\n"))
    write_state(data_dir, "p1", dict(PRIOR_SNAPSHOT))
    assert cli.main(["--data-dir", data_dir,
                     "ao", "status", "p1"]) == 0
    assert capsys.readouterr().out.strip() == "drifted"


@pytest.mark.integration
def test_s1_cli_adapter_commands_never_create_data_dir_or_db(
        fake_ao, rules, data_dir, capsys):
    """AC-S1 read-only through the CLI: adapter commands are dispatched
    before connect/migrate, so a missing --data-dir stays missing and
    no scopepilot.db is ever created."""
    missing = os.path.join(data_dir, "missing-dir")
    add_project(fake_ao, "p1", dict(
        OTHER_CONFIG,
        orchestrator={"agent": "claude-code", "agentConfig": {}},
        orchestratorRules="unrelated rules"))
    assert cli.main(["--data-dir", missing,
                     "ao", "status", "p1"]) == 0
    assert capsys.readouterr().out.strip() == "disabled"
    assert not os.path.exists(missing)
    # a refused disable creates nothing either
    assert cli.main(["--data-dir", missing,
                     "ao", "disable", "p1"]) == 2
    capsys.readouterr()
    assert not os.path.exists(missing)


@pytest.mark.integration
def test_s1_cli_adapter_commands_leave_existing_state_and_db_untouched(
        fake_ao, rules, data_dir, capsys):
    """AC-S1 read-only: with an existing data dir, `ao status` changes
    nothing on disk (no scopepilot.db appears), and `ao enable` only
    writes its own ao-adapter state file — never the DB."""
    install_state(fake_ao, "p1")
    write_state(data_dir, "p1", dict(PRIOR_SNAPSHOT))

    def snapshot():
        out = {}
        for root, _, files in os.walk(data_dir):
            for f in files:
                p = os.path.join(root, f)
                out[os.path.relpath(p, data_dir)] = Path(p).read_bytes()
        return out

    before = snapshot()
    assert cli.main(["--data-dir", data_dir,
                     "ao", "status", "p1"]) == 0
    assert capsys.readouterr().out.strip() == "enabled"
    assert snapshot() == before
    assert not any("scopepilot.db" in n for n in before)
    # enable writes only its own state file — still no DB
    add_project(fake_ao, "p2", dict(OTHER_CONFIG))
    assert cli.main(["--data-dir", data_dir, "ao", "enable", "p2",
                     "--harness", "codex"]) == 0
    capsys.readouterr()
    assert not os.path.exists(
        os.path.join(data_dir, "scopepilot.db"))
