"""Unit tests for the Orchestrator.inc (AO) integration (M9, AC-1..AC-4).

Every test names the AC it covers. All `ao` invocations go to a fake
executable on AO_BIN that records argv calls and answers from a JSON
state file — no live AO daemon, no live spawn. The fixtures model the
VERIFIED AO 0.15.6 surface: the `ao project get --json` envelope
({"status": "ok", "project": {..., "config": {"orchestrator":
{"agent", "agentConfig"}, "worker": {...}, ...}}}), `ao agent ls --json`
({"supported": [{"id", "label", "authStatus"}]}), `ao account ls --json`
({"accounts": [{"id", "provider", "kind", "signedIn", "loggedIn"}]}),
`set-config` field flags writing `config.orchestrator.agent` and the
top-level `config.orchestratorRulesFile` (with `,omitempty` empty-value
removal semantics), and the spawn line recovered from the pinned
binary — `spawned session <id> "<name>" (<harness>)` plus the optional
` (claimed <ref>)` and ` [prompt <n> B, system <m> B]` suffixes.

The fake also models the credential the DAEMON charges for a spawn
(D-38): `--account` charges that subscription account (validated
against the account store), while any other `--harness` charges the
daemon's single per-agent credential from the "agent_credentials"
store — the store AO never exposes, located here through the process
env (AO_FAKE_STATE). Each charge is recorded in "spawn_charges" and a
spawn whose embedded ScopePilot packet declares a different binding
is refused.
"""
import json
import os
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent))

import helpers
from scopepilot import accounts, ao_agent, gitops, scheduler
from scopepilot.db import tx
from scopepilot.errors import Conflict, ScopePilotError


FAKE_AO_SCRIPT = """#!/usr/bin/env python3
import json, os, sys, time

state_path = os.environ["AO_FAKE_STATE"]
with open(state_path) as f:
    st = json.load(f)
with open(st["log"], "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\\n")
args = sys.argv[1:]

def emit(obj):
    print(json.dumps(obj)); sys.exit(0)

def fail(msg, rc):
    print(msg, file=sys.stderr); sys.exit(rc)

def save():
    with open(state_path, "w") as f:
        json.dump(st, f)

def opt(name, default=None):
    return args[args.index(name) + 1] if name in args else default

def packet_from_prompt(text):
    # The ScopePilot packet embedded as the last line of --prompt.
    tail = (text or "").rsplit("\\n", 1)[-1].strip()
    try:
        obj = json.loads(tail)
    except ValueError:
        return None
    if isinstance(obj, dict) and "credential_binding" in obj:
        return obj
    return None

if st.get("force_stdout") is not None:
    print(st["force_stdout"]); sys.exit(0)

if args[:2] == ["agent", "ls"]:
    emit({"supported": st["supported"]})

if args[:2] == ["account", "ls"]:
    emit({"accounts": st.get("accounts", [])})

if args[:2] == ["session", "ls"]:
    proj = opt("--project")
    rows = [s for s in st.get("live_sessions", [])
            if proj is None or s.get("projectId") == proj]
    emit({"data": rows, "meta": {"hiddenTerminatedCount": 0,
                                 "hiddenOrchestratorCount": 0}})

if args[:2] == ["project", "get"]:
    proj = st["projects"].get(args[2])
    if proj is None:
        fail("project %s not found" % args[2], 3)
    emit({"status": "ok", "project": proj})

if args[:2] == ["project", "set-config"]:
    proj = st["projects"].get(args[2])
    if proj is None:
        fail("project %s not found" % args[2], 3)
    mode = st.get("set_config_mode", "ok")
    if mode == "fail":
        fail("set-config rejected: daemon busy", 5)
    if mode == "noapply":
        # reports success without persisting the change
        emit({"status": "ok", "project": proj})
    cfg = proj.setdefault("config", {})
    # A write racing ours, landing INSIDE the daemon's set-config
    # boundary — i.e. after the client's last project get. Field flags
    # merge into this state; --config-json would erase it (F5).
    patch = st.pop("set_config_external_patch", None)
    if patch:
        cfg.update(patch)
    if "--config-json" in args:
        proj["config"] = json.loads(opt("--config-json"))
    else:
        if "--orchestrator-agent" in args:
            v = opt("--orchestrator-agent")
            orch = cfg.setdefault("orchestrator", {})
            if v == "":
                # ,omitempty: an empty agent serializes back as absent
                orch.pop("agent", None)
                if not orch:
                    cfg.pop("orchestrator", None)
            else:
                orch["agent"] = v
        if "--orchestrator-rules-file" in args:
            v = opt("--orchestrator-rules-file")
            if v == "":
                cfg.pop("orchestratorRulesFile", None)
            else:
                cfg["orchestratorRulesFile"] = v
        if "--orchestrator-rules" in args:
            v = opt("--orchestrator-rules")
            if v == "":
                cfg.pop("orchestratorRules", None)
            else:
                cfg["orchestratorRules"] = v
    save()
    if mode == "apply-fail":
        fail("set-config: transport error after apply", 5)
    emit({"status": "ok", "project": proj})

if args[0] == "spawn":
    # Daemon-side charge identity (D-38): --account bills that
    # subscription account; otherwise the daemon bills its single
    # per-agent credential for --harness, held in the
    # "agent_credentials" store it never exposes. A spawn whose
    # ScopePilot packet claims a different binding is refused.
    if "--harness" in args or "--account" in args:
        h = opt("--harness", "")
        acct = opt("--account")
        if acct is not None:
            if acct not in {a.get("id")
                            for a in st.get("accounts", [])}:
                fail("spawn: account %s is not enrolled on this daemon"
                     % acct, 9)
            charged = acct
        else:
            creds = st.get("agent_credentials")
            if creds is None:
                # unmodeled store: the daemon's single per-agent
                # credential for h is the canonical binding token
                charged = "ao:%s" % h
            else:
                charged = creds.get(h)
                if charged is None:
                    fail("spawn: daemon holds no credential for "
                         "harness %s" % h, 9)
        pkt = packet_from_prompt(opt("--prompt", ""))
        if pkt is not None:
            if acct is not None:
                bound_ok = (pkt.get("ao_account") == acct
                            and pkt.get("credential_binding") == acct)
            else:
                bound_ok = (pkt.get("ao_account") is None
                            and pkt.get("credential_binding")
                            == "ao:%s" % h)
            if not bound_ok:
                fail("spawn: packet credential binding does not match "
                     "the credential this daemon charges", 9)
        st.setdefault("spawn_charges", []).append(
            {"session_id": st.get("session_id"), "harness": h,
             "account": acct, "credential": charged,
             "packet_account": None if pkt is None
             else pkt.get("account_id")})
        save()
    mode = st.get("spawn_mode", "ok")
    if mode == "fail":
        # post-exec ambiguous: the daemon created the session, then the
        # CLI exited non-zero — like a transport/reporting failure
        st.setdefault("sessions", []).append(
            {"id": st["session_id"], "name": opt("--name")})
        save()
        fail("spawn rejected: no capacity", 7)
    if mode == "sleep":
        time.sleep(float(st.get("sleep_seconds", 5)))
    if mode == "silent":
        sys.exit(0)
    if mode == "garbage":
        print("unrelated banner, no session identifier"); sys.exit(0)
    if mode == "json":
        emit({"session": {"id": st["session_id"]},
              "promptBytes": 11, "systemPromptBytes": 23})
    # AO 0.15.6 contract (recovered from the pinned binary, spawn.go:253):
    # `spawned session <id> "<name>" (<harness>)` + optional
    # ` (claimed <ref>)` (only with --claim-pr) and
    # ` [prompt <n> B, system <m> B]` (when prompt bytes are nonzero).
    suffix = ""
    if opt("--claim-pr"):
        suffix += " (claimed %s)" % opt("--claim-pr")
    prompt = opt("--prompt", "")
    if prompt or st.get("system_prompt_bytes", 0):
        suffix += " [prompt %d B, system %d B]" % (
            len(prompt), st.get("system_prompt_bytes", 0))
    print('spawned session %s "%s" (%s)%s'
          % (st["session_id"], opt("--name", "?"),
             opt("--harness", "?"), suffix))
    sys.exit(0)

fail("unknown ao invocation: %s" % " ".join(args), 2)
"""


FAKE_ACCOUNTS = [
    {"id": "device-claude", "provider": "claude", "device": True,
     "kind": "subscription", "default": True,
     "signedIn": True, "loggedIn": True},
    {"id": "device-codex", "provider": "codex", "device": True,
     "kind": "subscription", "email": "u@example.com", "plan": "plus",
     "default": True, "signedIn": True, "loggedIn": True},
]


def _project_fixture(path, pid="p1", *, with_orchestrator=True):
    """Mirror the real `ao project get scopepilot --json` shape observed
    on AO 0.15.6."""
    proj = {"id": pid, "name": pid, "kind": "single_repo",
            "path": str(path), "repo": "https://github.com/o/%s.git" % pid,
            "defaultBranch": "main", "agent": "claude-code",
            "config": {"containerReap": {}, "agentConfig": {},
                       "worker": {"agent": "devin", "agentConfig": {}},
                       "trackerIntake": {}, "customKey": {"keep": 1}}}
    if with_orchestrator:
        proj["config"]["orchestrator"] = {
            "agent": "other-orch", "agentConfig": {"x": 1}}
    return proj


class FakeAo:
    def __init__(self, script, state_path, log):
        self.script = script
        self.state_path = state_path
        self.log = log

    def state(self):
        return json.loads(self.state_path.read_text())

    def save(self, st):
        self.state_path.write_text(json.dumps(st))

    def calls(self):
        if not self.log.exists():
            return []
        return [json.loads(l) for l in self.log.read_text().splitlines()]

    def spawn_calls(self):
        return [c for c in self.calls() if c and c[0] == "spawn"]

    def set_config(self, pid, config):
        st = self.state()
        st["projects"][pid]["config"] = config
        self.save(st)

    def get_config(self, pid):
        return self.state()["projects"][pid]["config"]


@pytest.fixture
def fake_ao(tmp_path, monkeypatch):
    script = tmp_path / "fake-ao"
    script.write_text(FAKE_AO_SCRIPT)
    script.chmod(0o755)
    state_path = tmp_path / "ao_state.json"
    log = tmp_path / "ao_calls.log"
    state = {
        "log": str(log), "session_id": "sess-abc123",
        "sessions": [],
        "supported": [
            {"id": "claude-code", "label": "Claude Code",
             "authStatus": "authorized"},
            {"id": "codex", "label": "Codex",
             "authStatus": "authorized"},
            {"id": "devin", "label": "Devin",
             "authStatus": "authorized"},
        ],
        "accounts": [dict(a) for a in FAKE_ACCOUNTS],
        # The daemon's per-agent credential store (D-38): the identity
        # `ao agent ls` never exposes. A spawn for --harness charges
        # exactly this credential.
        "agent_credentials": {"devin": "dev-cred-9f3a"},
        "projects": {},
    }
    state_path.write_text(json.dumps(state))
    monkeypatch.setenv("AO_BIN", str(script))
    monkeypatch.setenv("AO_FAKE_STATE", str(state_path))
    fake = FakeAo(str(script), state_path, log)
    return fake


def add_ao_project(fake, pid, path, **kw):
    st = fake.state()
    st["projects"][pid] = _project_fixture(path, pid, **kw)
    fake.save(st)
    return st["projects"][pid]


def set_supported(fake, agents):
    st = fake.state()
    st["supported"] = agents
    fake.save(st)


def set_ao_accounts(fake, accts):
    st = fake.state()
    st["accounts"] = accts
    fake.save(st)


def set_spawn_mode(fake, mode, **extra):
    st = fake.state()
    st["spawn_mode"] = mode
    st.update(extra)
    fake.save(st)


def set_agent_credentials(fake, creds):
    """Replace the daemon's per-agent credential store (D-38)."""
    st = fake.state()
    st["agent_credentials"] = creds
    fake.save(st)


def set_live_sessions(fake, sessions):
    """Rows returned by fake `ao session ls` (the live daemon's data
    array: live worker sessions; orchestrator sessions are hidden)."""
    st = fake.state()
    st["live_sessions"] = sessions
    fake.save(st)


def live_session(sid, *, harness="devin", project="p1", role="worker",
                 branch="ao/foreign/root", terminated=False):
    return {"id": sid, "projectId": project, "role": role,
            "status": "working", "activity": "active",
            "harness": harness, "branch": branch, "prs": [],
            "isTerminated": terminated,
            "provisionState": "ready"}


def set_config_mode(fake, mode):
    st = fake.state()
    st["set_config_mode"] = mode
    fake.save(st)


def make_account(env, account_id, *, harness="devin", credential_ref=None,
                 grants=(), capacity=1, assurance="provider-verified"):
    if credential_ref is None and harness not in \
            ao_agent._AO_ACCOUNT_PROVIDERS:
        # F3: account-less harnesses launch on the daemon's single
        # credential — enrolment must declare the canonical binding.
        credential_ref = ao_agent._daemon_binding_ref(harness)
    accounts.enroll(env.conn, account_id=account_id, provider="cognition",
                    harness=harness, alias=account_id, owner="admin",
                    credential_ref=credential_ref, capacity=capacity,
                    now=env.clock.now())
    accounts.verify(env.conn, account_id, assurance=assurance,
                    verification_type="canary", now=env.clock.now())
    for pid, role, backend in grants:
        accounts.grant(env.conn, account_id, pid, role, backend)


def make_ao_task(env, task_id="t1", account="a1", *, backend="ao",
                 base_sha=None):
    helpers.make_task(env, task_id, selector=helpers.exact(account),
                      backend=backend, base_sha=base_sha)


def insert_ao_attempt(env, attempt_id, *, task_id="t1", state="queued",
                      account_id=None, base_sha=None, checkpoint_sha=None,
                      fence=None):
    ts = str(env.clock.now())
    if fence is not None:
        env.conn.execute(
            "INSERT INTO fences (fence, attempt_id, created_at)"
            " VALUES (?,?,?)", (fence, attempt_id, ts))
        env.conn.execute(
            "UPDATE tasks SET active_fence=? WHERE task_id=?"
            " AND task_revision=1", (fence, task_id))
    env.conn.execute(
        "INSERT INTO attempts (attempt_id, project_id, task_id,"
        " task_revision, role, backend, account_id, state, base_sha,"
        " checkpoint_sha, fence, created_at, updated_at)"
        " VALUES (?, 'p1', ?, 1, 'worker', 'ao', ?, ?, ?, ?, ?, ?, ?)",
        (attempt_id, task_id, account_id, state, base_sha,
         checkpoint_sha, fence, ts, ts))


def reserve_attempt(env, task_id="t1"):
    """scheduler.reserve -> a real 'reserved' attempt holding slots."""
    task = helpers.task_row(env, task_id)
    with tx(env.conn):
        att, reason = scheduler.reserve(env.conn, task,
                                        now=env.clock.now())
    assert att is not None, reason
    return att["attempt_id"]


def occupied_slot(env, account_id):
    """Insert a foreign attempt holding the account's only slot."""
    env.conn.execute(
        "INSERT INTO attempts (attempt_id, project_id, task_id,"
        " task_revision, role, backend, account_id, state, created_at,"
        " updated_at) VALUES ('other-att', 'p1', 't1', 1, 'worker',"
        " 'ao', ?, 'running', ?, ?)",
        (account_id, str(env.clock.now()), str(env.clock.now())))
    env.conn.execute(
        "UPDATE account_slots SET attempt_id='other-att'"
        " WHERE account_id=? AND attempt_id IS NULL", (account_id,))


def free_slots(env, account_id):
    return helpers.free_account_slots(env, account_id)


def attempt(env, attempt_id):
    return helpers.attempt_row(env, attempt_id)


# ---------------------------------------------------------------- AC-4

def test_ac4_argv_list_and_project_get(env, fake_ao, tmp_path):
    """AC-4: ao calls use argv lists; project get parses the real
    envelope shape."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    proj = ao_agent._project("p1")
    assert proj["id"] == "p1" and proj["path"] == str(repo)
    assert proj["config"]["orchestrator"]["agent"] == "other-orch"
    assert fake_ao.calls() == [["project", "get", "p1", "--json"]]


def test_ac4_missing_binary_raises_scopepilot_error(env, fake_ao):
    """AC-4/F8: a nonexistent AO_BIN gives ScopePilotError, not OSError."""
    with pytest.raises(ScopePilotError):
        ao_agent.run_ao(["status"], ao_bin=str(
            Path(env.tmp_path) / "no-such-ao"))


def test_ac4_missing_binary_is_pre_exec(env, fake_ao):
    """AC-4/F1: a missing binary is pre_exec — provably no AO effects."""
    with pytest.raises(ScopePilotError) as ei:
        ao_agent.run_ao(["status"], ao_bin=str(
            Path(env.tmp_path) / "no-such-ao"))
    assert getattr(ei.value, "pre_exec", False) is True


def test_ac4_non_executable_raises_scopepilot_error(env, fake_ao):
    """AC-4/F8: a non-executable AO_BIN (PermissionError) is wrapped."""
    path = Path(env.tmp_path) / "not-exec"
    path.write_text("x")
    path.chmod(0o644)
    with pytest.raises(ScopePilotError):
        ao_agent.run_ao(["status"], ao_bin=str(path))


def test_ac4_non_executable_is_pre_exec(env, fake_ao):
    """AC-4/F1: a failed exec is provably not a launched AO command."""
    path = Path(env.tmp_path) / "not-exec"
    path.write_text("x")
    path.chmod(0o644)
    with pytest.raises(ScopePilotError) as ei:
        ao_agent.run_ao(["status"], ao_bin=str(path))
    assert getattr(ei.value, "pre_exec", False) is True


def test_ac4_nonzero_exit_raises(env, fake_ao):
    """AC-4: a failing ao gives a clear ScopePilotError."""
    with pytest.raises(ScopePilotError) as ei:
        ao_agent.run_ao(["bogus", "command"])
    assert "rc=2" in str(ei.value)


def test_ac4_nonzero_exit_is_post_exec(env, fake_ao):
    """AC-4/F1: a non-zero exit is post-exec — effects unknown, never
    proof that nothing happened."""
    with pytest.raises(ScopePilotError) as ei:
        ao_agent.run_ao(["bogus", "command"])
    assert getattr(ei.value, "post_exec", False) is True


def test_ac4_timeout_marks_ambiguous(env, fake_ao):
    """AC-4/F1: timeout errors carry ambiguous=True (spawn may exist)."""
    set_spawn_mode(fake_ao, "sleep", sleep_seconds=5)
    with pytest.raises(ScopePilotError) as ei:
        ao_agent.run_ao(["spawn"], timeout=0.3)
    assert getattr(ei.value, "ambiguous", False) is True


def test_ac4_invalid_json_raises(env, fake_ao):
    st = fake_ao.state()
    st["force_stdout"] = "not json at all"
    fake_ao.save(st)
    with pytest.raises(ScopePilotError):
        ao_agent.run_ao(["project", "get", "p1", "--json"],
                        parse_json=True)


def test_ac4_account_ls_shape(env, fake_ao):
    """AC-4/F3: ao account ls is called with argv list and parsed per
    the observed 0.15.6 shape."""
    accts = ao_agent._ao_accounts()
    assert {a["id"] for a in accts} == {"device-claude", "device-codex"}
    assert fake_ao.calls() == [["account", "ls", "--json"]]


def test_ac4_spawn_output_contract_full_line(env, fake_ao):
    """AC-4/A3: the complete AO 0.15.6 success line recovered from the
    pinned binary (fmt.Fprintf at spawn.go:253) — including BOTH
    optional suffixes — parses to the session id."""
    line = ('spawned session sess-9f2a "scopepilot-t1-att1" (devin)'
            ' (claimed 77) [prompt 311 B, system 4021 B]\n')
    assert ao_agent._parse_session_id(line) == "sess-9f2a"


def test_ac4_spawn_contract_line_is_anchored(env, fake_ao):
    """AC-4/A3: the contract line is anchored at line start — a
    'spawned session' mention mid-line (e.g. inside another field or a
    warning) cannot shadow the real success line. Fails under the old
    unanchored search."""
    text = ('warning: spawned session bogus-mention not a result\n'
            'spawned session sess-real "n" (devin)'
            ' [prompt 1 B, system 2 B]\n')
    assert ao_agent._parse_session_id(text) == "sess-real"


def test_ac4_spawn_contract_fake_emits_real_shape(env, fake_ao):
    """AC-4/A3: the fixture itself emits the recovered 0.15.6 contract —
    harness in parens, claimed suffix only with --claim-pr, prompt-byte
    suffix whenever a prompt is passed."""
    set_spawn_mode(fake_ao, "ok")
    out = ao_agent.run_ao(["spawn", "--name", "w", "--harness", "devin",
                            "--prompt", "hello"])
    assert out == ('spawned session sess-abc123 "w" (devin)'
                   ' [prompt 5 B, system 0 B]\n')
    assert ao_agent._parse_session_id(out) == "sess-abc123"


# ---------------------------------------------------------------- AC-1

def test_ac1_enable_preserves_other_config(env, fake_ao, tmp_path):
    """AC-1: enable sets orchestrator agent + top-level
    orchestratorRulesFile via field flags and preserves every other
    saved config key."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    out = ao_agent.enable(env.conn, "p1", now=env.clock.now())
    assert out["enabled"] is True and out["harness"] == "claude-code"
    cfg = fake_ao.get_config("p1")
    assert cfg["orchestrator"]["agent"] == "claude-code"
    assert cfg["orchestratorRulesFile"] == \
        ao_agent.DEFAULT_REPO_RULES_RELPATH
    # pre-existing orchestrator keys and unrelated config preserved
    assert cfg["orchestrator"]["agentConfig"] == {"x": 1}
    assert cfg["customKey"] == {"keep": 1}
    assert cfg["worker"]["agent"] == "devin"
    # field flags used, not a wholesale --config-json replace
    sc = [c for c in fake_ao.calls() if c[:2] == ["project", "set-config"]]
    assert len(sc) == 1 and "--config-json" not in sc[0]
    rules = repo / ao_agent.DEFAULT_REPO_RULES_RELPATH
    assert rules.read_text() == \
        ao_agent.RULES_TEMPLATE_PATH.read_text()


def test_ac1_enable_custom_harness_and_rules_file(env, fake_ao, tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    ao_agent.enable(env.conn, "p1", harness="codex",
                    rules_relpath="docs/ORCH.md", now=env.clock.now())
    cfg = fake_ao.get_config("p1")
    assert cfg["orchestrator"]["agent"] == "codex"
    assert cfg["orchestratorRulesFile"] == "docs/ORCH.md"
    assert (repo / "docs" / "ORCH.md").is_file()
    assert ao_agent.status(env.conn, "p1")["enabled"] is True


def test_ac1_enable_default_harness_requires_authorization(
        env, fake_ao, tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    set_supported(fake_ao, [{"id": "claude-code", "label": "Claude Code",
                            "authStatus": "unauthorized"}])
    with pytest.raises(ScopePilotError):
        ao_agent.enable(env.conn, "p1", now=env.clock.now())
    assert not any(c[:2] == ["project", "set-config"]
                   for c in fake_ao.calls())


@pytest.mark.parametrize("bad", ["/abs/x.md", "../x.md", "a/../../x.md",
                                 ".", ""])
def test_ac1_enable_rejects_bad_relpath(env, fake_ao, tmp_path, bad):
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    with pytest.raises(ScopePilotError):
        ao_agent.enable(env.conn, "p1", rules_relpath=bad,
                        now=env.clock.now())
    assert not any(c[:2] == ["project", "set-config"]
                   for c in fake_ao.calls())


def test_ac1_enable_symlinked_dir_escape_rejected(env, fake_ao, tmp_path):
    """AC-1/F9: a rules path through a symlinked directory must not write
    outside the project repository."""
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (repo / "link").symlink_to(outside)
    add_ao_project(fake_ao, "p1", repo)
    with pytest.raises(ScopePilotError):
        ao_agent.enable(env.conn, "p1",
                        rules_relpath="link/evil.md",
                        now=env.clock.now())
    assert not (outside / "evil.md").exists()
    assert not any(c[:2] == ["project", "set-config"]
                   for c in fake_ao.calls())


def test_ac1_enable_symlinked_leaf_rejected(env, fake_ao, tmp_path):
    """AC-1/F9: an existing leaf symlink pointing outside the repo is not
    followed for writing."""
    repo = tmp_path / "repo"
    repo.mkdir()
    outside_file = tmp_path / "outside.md"
    outside_file.write_text("keep me\n")
    (repo / "leaf.md").symlink_to(outside_file)
    add_ao_project(fake_ao, "p1", repo)
    with pytest.raises(ScopePilotError):
        ao_agent.enable(env.conn, "p1", rules_relpath="leaf.md",
                        now=env.clock.now())
    assert outside_file.read_text() == "keep me\n"


def test_ac1_rules_write_ancestor_swap_race(env, fake_ao, tmp_path):
    """AC-1/F9: racing an ancestor directory <-> symlink swap can never
    redirect the write outside the repo — each component is opened
    O_NOFOLLOW relative to its pinned parent fd, so there is no
    check-then-open window."""
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    link = repo / "d"
    stop = threading.Event()

    def flipper():
        while not stop.is_set():
            try:
                if link.is_symlink():
                    link.unlink()
                elif link.exists():
                    os.rmdir(link)
                elif not stop.is_set():
                    os.symlink(outside, link)
            except (FileExistsError, FileNotFoundError,
                    NotADirectoryError, OSError):
                pass

    t = threading.Thread(target=flipper)
    t.start()
    try:
        for _ in range(200):
            try:
                ao_agent._write_rules_file(str(repo), "d/f.md", "x\n")
            except ScopePilotError:
                pass
            assert not (outside / "f.md").exists()
    finally:
        stop.set()
        t.join(timeout=5)


def test_ac1_reenable_keeps_original_snapshot(env, fake_ao, tmp_path):
    """AC-1/F5: a second enable while still enabled does not overwrite
    the pre-ScopePilot snapshot."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    original = fake_ao.get_config("p1")["orchestrator"]
    ao_agent.enable(env.conn, "p1", now=env.clock.now())
    ao_agent.enable(env.conn, "p1", now=env.clock.now())
    row = env.conn.execute(
        "SELECT payload FROM events WHERE kind='ao.enabled'"
        " ORDER BY event_id DESC LIMIT 1").fetchone()
    saved = json.loads(row["payload"])
    assert saved["prev_orch_keys"]["orchestrator"] == original
    ao_agent.disable(env.conn, "p1", now=env.clock.now())
    assert fake_ao.get_config("p1")["orchestrator"] == original


def test_ac1_enable_set_config_clean_failure_retry(env, fake_ao,
                                                   tmp_path):
    """AC-1/F5: when set-config fails WITHOUT applying, a retry enable
    succeeds and disable still restores the original config."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    original_cfg = fake_ao.get_config("p1")
    set_config_mode(fake_ao, "fail")
    with pytest.raises(ScopePilotError):
        ao_agent.enable(env.conn, "p1", now=env.clock.now())
    assert fake_ao.get_config("p1") == original_cfg  # untouched
    set_config_mode(fake_ao, "ok")
    ao_agent.enable(env.conn, "p1", now=env.clock.now())
    ao_agent.disable(env.conn, "p1", now=env.clock.now())
    assert fake_ao.get_config("p1") == original_cfg


def test_ac1_enable_apply_fail_retry_preserves_original(
        env, fake_ao, tmp_path):
    """AC-1/F5: when set-config fails ambiguously AFTER applying (timeout
    on a successful write), a retry enable must not snapshot our own
    install as the 'previous' config — the recorded pending snapshot is
    authoritative and disable restores the ORIGINAL config."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    original_cfg = fake_ao.get_config("p1")
    set_config_mode(fake_ao, "apply-fail")
    with pytest.raises(ScopePilotError):
        ao_agent.enable(env.conn, "p1", now=env.clock.now())
    # the ambiguous failure actually applied our install
    assert fake_ao.get_config("p1")["orchestratorRulesFile"] == \
        ao_agent.DEFAULT_REPO_RULES_RELPATH
    set_config_mode(fake_ao, "ok")
    ao_agent.enable(env.conn, "p1", now=env.clock.now())  # retry
    row = env.conn.execute(
        "SELECT payload FROM events WHERE kind='ao.enabled'"
        " ORDER BY event_id DESC LIMIT 1").fetchone()
    saved = json.loads(row["payload"])
    assert saved["prev_orch_keys"]["orchestrator"] == \
        original_cfg["orchestrator"]
    ao_agent.disable(env.conn, "p1", now=env.clock.now())
    assert fake_ao.get_config("p1") == original_cfg


def test_ac1_pending_install_can_be_disabled(env, fake_ao, tmp_path):
    """AC-1/F5: an enable whose set-config applied but whose confirmation
    event was never written (crash/ambiguous failure) is still
    recoverable: disable restores the original via the pending
    snapshot."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    original_cfg = fake_ao.get_config("p1")
    set_config_mode(fake_ao, "apply-fail")
    with pytest.raises(ScopePilotError):
        ao_agent.enable(env.conn, "p1", now=env.clock.now())
    set_config_mode(fake_ao, "ok")
    st = ao_agent.status(env.conn, "p1")
    assert st["enabled"] is False
    assert st["pending_install"] is True
    out = ao_agent.disable(env.conn, "p1", now=env.clock.now())
    assert out["enabled"] is False
    assert fake_ao.get_config("p1") == original_cfg


def test_ac1_orchestrator_rule_keys_restored(env, fake_ao, tmp_path):
    """AC-1/F5: the snapshot covers ALL orchestrator-related config keys
    (orchestrator object + top-level orchestratorRules /
    orchestratorRulesFile), so a pre-existing rules file pointer is
    restored and our rules file pointer is removed."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    cfg = fake_ao.get_config("p1")
    cfg["orchestratorRules"] = "standing rules"
    cfg["orchestratorRulesFile"] = "old/RULES.md"
    fake_ao.set_config("p1", cfg)
    original_cfg = fake_ao.get_config("p1")
    ao_agent.enable(env.conn, "p1", now=env.clock.now())
    mid = fake_ao.get_config("p1")
    assert mid["orchestratorRulesFile"] == \
        ao_agent.DEFAULT_REPO_RULES_RELPATH
    assert mid["orchestratorRules"] == "standing rules"  # untouched flag
    ao_agent.disable(env.conn, "p1", now=env.clock.now())
    assert fake_ao.get_config("p1") == original_cfg


def test_ac1_disable_restores_exact_prev(env, fake_ao, tmp_path):
    """AC-1/AC-2(F5): disable restores the snapshot through the field
    flags enable touched — ONE daemon-side merge — preserving all
    other config keys; --config-json is never sent."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    original_cfg = fake_ao.get_config("p1")
    original_orch = dict(original_cfg["orchestrator"])
    ao_agent.enable(env.conn, "p1", now=env.clock.now())
    out = ao_agent.disable(env.conn, "p1", now=env.clock.now())
    assert out["restored_orchestrator"] == original_orch
    assert fake_ao.get_config("p1") == original_cfg
    sc = [c for c in fake_ao.calls() if c[:2] == ["project", "set-config"]]
    assert not any("--config-json" in c for c in sc)
    last = sc[-1]
    assert last[last.index("--orchestrator-agent") + 1] == "other-orch"
    assert last[last.index("--orchestrator-rules-file") + 1] == ""


def test_ac1_disable_drops_orchestrator_key_when_absent(
        env, fake_ao, tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo, with_orchestrator=False)
    original_cfg = fake_ao.get_config("p1")
    ao_agent.enable(env.conn, "p1", now=env.clock.now())
    ao_agent.disable(env.conn, "p1", now=env.clock.now())
    cfg = fake_ao.get_config("p1")
    assert "orchestrator" not in cfg
    assert "orchestratorRulesFile" not in cfg
    assert cfg == original_cfg


def test_ac1_disable_without_event_refuses(env, fake_ao, tmp_path):
    """AC-1/F5/F6: with no enable record, disable never touches
    externally-managed orchestrator config — even when a file merely
    shares the ScopePilot rules filename."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    cfg = fake_ao.get_config("p1")
    cfg["orchestratorRulesFile"] = \
        "tools/SCOPEPILOT_ORCHESTRATOR.md"  # unrelated, same basename
    fake_ao.set_config("p1", cfg)
    with pytest.raises(Conflict):
        ao_agent.disable(env.conn, "p1", now=env.clock.now())
    assert fake_ao.get_config("p1") == cfg
    assert not any("--config-json" in c for c in fake_ao.calls())


def test_ac1_disable_refuses_external_modification(env, fake_ao,
                                                   tmp_path):
    """AC-1/F5: if the orchestrator changed after our enable, disable
    refuses rather than overwriting the newer config."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    ao_agent.enable(env.conn, "p1", now=env.clock.now())
    cfg = fake_ao.get_config("p1")
    cfg["orchestrator"]["agent"] = "externally-set"
    fake_ao.set_config("p1", cfg)
    with pytest.raises(Conflict):
        ao_agent.disable(env.conn, "p1", now=env.clock.now())
    assert fake_ao.get_config("p1")["orchestrator"]["agent"] == \
        "externally-set"


def test_ac1_disable_idempotent_when_already_restored(
        env, fake_ao, tmp_path):
    """AC-1/F5: disable after an external/manual restore is a no-op that
    still closes the enable marker."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    original_cfg = fake_ao.get_config("p1")
    ao_agent.enable(env.conn, "p1", now=env.clock.now())
    fake_ao.set_config("p1", original_cfg)  # operator restored manually
    out = ao_agent.disable(env.conn, "p1", now=env.clock.now())
    assert out["enabled"] is False
    assert fake_ao.get_config("p1") == original_cfg


def test_ac1_status_requires_active_enable(env, fake_ao, tmp_path):
    """AC-1/F6: status reports enabled only while the live config matches
    an active enable event."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    st = ao_agent.status(env.conn, "p1")
    assert st["enabled"] is False
    assert st["repo_path"] == str(repo)
    ao_agent.enable(env.conn, "p1", now=env.clock.now())
    st = ao_agent.status(env.conn, "p1")
    assert st["enabled"] is True
    assert st["orchestrator_agent"] == "claude-code"
    assert st["rules_file"] == ao_agent.DEFAULT_REPO_RULES_RELPATH
    ao_agent.disable(env.conn, "p1", now=env.clock.now())
    assert ao_agent.status(env.conn, "p1")["enabled"] is False


def test_ac1_status_basename_alone_is_not_enabled(env, fake_ao, tmp_path):
    """AC-1/F6: an unrelated rulesFile sharing our filename is not
    reported as ScopePilot without a matching enable event."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    cfg = fake_ao.get_config("p1")
    cfg["orchestratorRulesFile"] = "other/SCOPEPILOT_ORCHESTRATOR.md"
    fake_ao.set_config("p1", cfg)
    assert ao_agent.status(env.conn, "p1")["enabled"] is False


def test_ac1_status_after_tamper_reports_disabled(env, fake_ao, tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    ao_agent.enable(env.conn, "p1", now=env.clock.now())
    cfg = fake_ao.get_config("p1")
    cfg["orchestratorRulesFile"] = "elsewhere/other.md"
    fake_ao.set_config("p1", cfg)
    assert ao_agent.status(env.conn, "p1")["enabled"] is False


# ---------------------------------------------------------------- AC-3

def _ao_env(env, fake_ao, tmp_path, *, base_sha=None, with_repo=True):
    """AO project wired to a real repo dir + enrolled devin account."""
    if with_repo:
        _, head, seed = helpers.make_repo(tmp_path)
        repo_path = seed
    else:
        head = None
        repo_path = tmp_path / "repo"
        repo_path.mkdir()
    add_ao_project(fake_ao, "p1", repo_path)
    make_account(env, "a1", harness="devin",
                 grants=[("p1", "worker", "ao")])
    return head, repo_path


def test_ac3_spawn_argv_and_session_recorded(env, fake_ao, tmp_path):
    """AC-3: queued attempt -> ao spawn with project/kind/harness/branch/
    name/prompt; session id recorded; slots claimed; intent launched."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=head, fence=7)
    out = ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert out["session_id"] == "sess-abc123"
    assert out["state"] == "running"
    spawn = fake_ao.spawn_calls()[0]
    assert spawn[:3] == ["spawn", "--project", "p1"]
    assert "--kind" in spawn and spawn[spawn.index("--kind") + 1] == "worker"
    assert spawn[spawn.index("--harness") + 1] == "devin"
    assert spawn[spawn.index("--branch") + 1].startswith("scopepilot/att1/")
    assert spawn[spawn.index("--base") + 1] == "scopepilot/att1-base"
    assert "--account" not in spawn  # devin: no AO subscription account
    prompt = spawn[spawn.index("--prompt") + 1]
    assert '"attempt_id": "att1"' in prompt and '"fence": 7' in prompt
    att = attempt(env, "att1")
    assert att["state"] == "running"
    assert att["external_handle"] == "sess-abc123"
    assert att["runner"] == "ao"
    assert free_slots(env, "a1") == 0
    intent = env.conn.execute(
        "SELECT status FROM dispatch_intents WHERE attempt_id='att1'"
    ).fetchone()
    assert intent["status"] == "launched"


def test_ac3_reserved_non_ao_attempt_hands_off_first(env, fake_ao,
                                                    tmp_path):
    """AC-3/F2: a reserved non-AO attempt is handed off first; the packet
    carries the successor attempt id and its fresh fence."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", backend="fake", base_sha=head)
    accounts.grant(env.conn, "a1", "p1", "worker", "fake")
    att_id = reserve_attempt(env)
    old_fence = attempt(env, att_id)["fence"]
    out = ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    successor = out["attempt_id"]
    assert successor != att_id
    assert attempt(env, att_id)["state"] == "stopped"
    succ = attempt(env, successor)
    assert succ["state"] == "running" and succ["backend"] == "ao"
    assert succ["fence"] != old_fence
    spawn = fake_ao.spawn_calls()[0]
    prompt = spawn[spawn.index("--prompt") + 1]
    assert f'"attempt_id": "{successor}"' in prompt
    assert f'"fence": {succ["fence"]}' in prompt
    assert spawn[spawn.index("--branch") + 1].startswith(
        f"scopepilot/{successor}/")


def test_ac3_reserved_ao_attempt_claimed_atomically(env, fake_ao,
                                                   tmp_path):
    """AC-3/F1: a reserved AO attempt keeps its existing slots through a
    single-transaction claim (no release/re-attach window)."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)  # backend 'ao' task -> reserved
    assert attempt(env, att_id)["state"] == "reserved"
    out = ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert out["attempt_id"] == att_id  # no successor churn
    att = attempt(env, att_id)
    assert att["state"] == "running"
    assert att["external_handle"] == "sess-abc123"
    assert free_slots(env, "a1") == 0


def test_ac3_reserved_claim_failure_keeps_reservation(env, fake_ao,
                                                      tmp_path):
    """AC-3/F1/F10: if eligibility fails, the reserved attempt keeps its
    state and slots — the claim is one transaction, not release-then-
    attach."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    accounts.set_enabled(env.conn, "a1", False, now=env.clock.now())
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "reserved"
    assert free_slots(env, "a1") == 0  # slot still held by the attempt
    assert not fake_ao.spawn_calls()


def test_ac3_capacity_full_prevents_spawn(env, fake_ao, tmp_path):
    """AC-3/F1: capacity is locked before `ao spawn`; a full account slot
    never leaks an orphan AO session."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    occupied_slot(env, "a1")
    insert_ao_attempt(env, "att1", base_sha=head, fence=3)
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert not fake_ao.spawn_calls()
    assert attempt(env, "att1")["state"] == "queued"


def test_ac3_nonzero_spawn_exit_quarantines(env, fake_ao, tmp_path):
    """AC-3/F1: a non-zero spawn exit is NOT evidence no session was
    created — the fake records a session then exits non-zero, and the
    attempt is quarantined keeping its slots."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                      fence=5)
    set_spawn_mode(fake_ao, "fail")
    with pytest.raises(ScopePilotError):
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    att = attempt(env, "att1")
    assert att["state"] == "quarantined"
    assert free_slots(env, "a1") == 0  # slots retained until resolved
    assert fake_ao.state()["sessions"] == [
        {"id": "sess-abc123", "name": "scopepilot-t1-att1"}]


def test_ac3_preexec_spawn_failure_requeues(env, fake_ao, tmp_path,
                                            monkeypatch):
    """AC-3/F1: a pre-exec failure provably launched nothing — the claim
    is undone and the attempt returns to 'queued' with slots released
    (and runner cleared so a retry CAS can succeed)."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                      fence=5)
    real_run_ao = ao_agent.run_ao

    def refusing(args, **kw):
        if args and args[0] == "spawn":
            err = ScopePilotError("ao command failed to start")
            err.pre_exec = True
            raise err
        return real_run_ao(args, **kw)

    monkeypatch.setattr(ao_agent, "run_ao", refusing)
    with pytest.raises(ScopePilotError):
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    att = attempt(env, "att1")
    assert att["state"] == "queued"
    assert att["external_handle"] is None
    assert att["runner"] is None
    assert free_slots(env, "a1") == 1
    intent = env.conn.execute(
        "SELECT status FROM dispatch_intents WHERE attempt_id='att1'"
    ).fetchone()
    assert intent["status"] == "abandoned"


@pytest.mark.parametrize("mode", ["silent", "garbage"])
def test_ac3_unparseable_spawn_quarantines(env, fake_ao, tmp_path, mode):
    """AC-3/F1: rc=0 with no parseable session id is ambiguous — the
    session may exist — so the attempt is quarantined, keeping slots."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                      fence=5)
    set_spawn_mode(fake_ao, mode)
    with pytest.raises(ScopePilotError):
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    att = attempt(env, "att1")
    assert att["state"] == "quarantined"
    assert free_slots(env, "a1") == 0  # slots retained until resolved


def test_ac3_spawn_timeout_quarantines(env, fake_ao, tmp_path,
                                        monkeypatch):
    """AC-3/F1: an ambiguous (timeout) spawn error quarantines instead of
    releasing slots."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                      fence=5)
    real_run_ao = ao_agent.run_ao

    def timing_out(args, **kw):
        if args and args[0] == "spawn":
            err = ScopePilotError("ao command timed out after 120s")
            err.ambiguous = True
            raise err
        return real_run_ao(args, **kw)

    monkeypatch.setattr(ao_agent, "run_ao", timing_out)
    with pytest.raises(ScopePilotError):
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert attempt(env, "att1")["state"] == "quarantined"
    assert free_slots(env, "a1") == 0


def test_ac3_mid_spawn_crash_is_reconciled(env, fake_ao, tmp_path):
    """AC-3/F1: a running AO attempt whose handle was never recorded is
    picked up by scheduler.reconcile and quarantined — even when a
    foreign runner's state file would otherwise probe 'never'."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                      fence=5)
    # a fake-runner state file exists with an unrelated handle
    env.runner.start({"attempt_id": "unrelated", "packet_digest": "d"})
    ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    # simulate the crash window: session launched but handle unrecorded
    env.conn.execute(
        "UPDATE attempts SET external_handle=NULL WHERE attempt_id='att1'")
    report = scheduler.reconcile(env.conn, {"fake": env.runner},
                                 now=env.clock.now())
    assert report["quarantined"] == ["att1"]
    att = attempt(env, "att1")
    assert att["state"] == "quarantined"
    assert free_slots(env, "a1") == 0


def test_ac3_concurrent_claim_does_not_overwrite(env, fake_ao, tmp_path,
                                                 monkeypatch):
    """AC-3/F1: if a competing caller attaches the attempt between our
    read and our CAS marker, we fail with Conflict and never overwrite
    the dispatch intent or runner of a now-running attempt."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                      fence=5)
    real_mat = ao_agent._materialize_base

    def racing_materialize(*a, **kw):
        # a competing caller wins the attach while we prepare the base
        env.conn.execute(
            "UPDATE attempts SET state='running', runner='other',"
            " external_handle='sess-race' WHERE attempt_id='att1'")
        return real_mat(*a, **kw)

    monkeypatch.setattr(ao_agent, "_materialize_base",
                        racing_materialize)
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    att = attempt(env, "att1")
    assert att["state"] == "running"
    assert att["runner"] == "other"
    assert att["external_handle"] == "sess-race"
    assert not fake_ao.spawn_calls()
    assert env.conn.execute(
        "SELECT COUNT(*) FROM dispatch_intents WHERE attempt_id='att1'"
    ).fetchone()[0] == 0


def test_ac3_concurrent_reserved_claim_does_not_overwrite(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-3/F1: the reserved-path CAS also refuses to touch an attempt
    a competitor already moved to running."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    real_mat = ao_agent._materialize_base

    def racing_materialize(*a, **kw):
        env.conn.execute(
            "UPDATE attempts SET state='running' WHERE attempt_id=?",
            (att_id,))
        return real_mat(*a, **kw)

    monkeypatch.setattr(ao_agent, "_materialize_base",
                        racing_materialize)
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert attempt(env, att_id)["state"] == "running"
    assert not fake_ao.spawn_calls()


def test_ac3_disabled_before_attach_cannot_launch(env, fake_ao, tmp_path,
                                                  monkeypatch):
    """AC-3/F10: an account disabled after the eligibility pre-check but
    before the slot claim is caught by the post-claim recheck — the
    claim is rolled back, no spawn ever runs."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                      fence=5)
    real_mat = ao_agent._materialize_base

    def disabling_materialize(*a, **kw):
        accounts.set_enabled(env.conn, "a1", False, now=env.clock.now())
        return real_mat(*a, **kw)

    monkeypatch.setattr(ao_agent, "_materialize_base",
                        disabling_materialize)
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    att = attempt(env, "att1")
    assert att["state"] == "queued"
    assert free_slots(env, "a1") == 1
    assert not fake_ao.spawn_calls()


def test_ac3_disabled_before_reserved_claim_cannot_launch(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-3/F10: same guarantee on the reserved path — eligibility is
    verified inside the claim transaction."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    real_mat = ao_agent._materialize_base

    def disabling_materialize(*a, **kw):
        accounts.set_enabled(env.conn, "a1", False, now=env.clock.now())
        return real_mat(*a, **kw)

    monkeypatch.setattr(ao_agent, "_materialize_base",
                        disabling_materialize)
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "reserved"
    assert free_slots(env, "a1") == 0
    assert not fake_ao.spawn_calls()


def test_ac3_base_ref_materialized_in_ao_repo(env, fake_ao, tmp_path):
    """AC-3/F4: --base points at a verified ref created in the AO
    project's repository (not merely the ScopePilot sot)."""
    head, seed = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                      fence=5)
    ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert gitops.rev_parse_or_none(seed, "scopepilot/att1-base") == head
    spawn = fake_ao.spawn_calls()[0]
    assert spawn[spawn.index("--base") + 1] == "scopepilot/att1-base"


def test_ac3_base_missing_in_ao_repo_fails_closed(env, fake_ao, tmp_path):
    """AC-3/F4/F11: when the AO project repo lacks the attempt base the
    spawn fails before claiming slots — no silent default-branch
    fallback."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    missing = "0" * 40
    make_ao_task(env, "t1", "a1", base_sha=missing)
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=missing,
                      fence=5)
    with pytest.raises(ScopePilotError):
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    att = attempt(env, "att1")
    assert att["state"] == "queued"
    assert free_slots(env, "a1") == 1
    assert not fake_ao.spawn_calls()


def test_ac3_no_approved_base_fails_closed(env, fake_ao, tmp_path):
    """AC-3/F4: an attempt with no approved base SHA and no checkpoint is
    never spawned — AO would silently start it on the project default
    branch. No launch, slots intact."""
    _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=None)
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=None,
                      fence=5)
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    att = attempt(env, "att1")
    assert att["state"] == "queued"
    assert free_slots(env, "a1") == 1
    assert not fake_ao.spawn_calls()


def test_ac3_base_provenance_mismatch_fails(env, fake_ao, tmp_path):
    """AC-3/F4: a recorded attempt base that disagrees with the task
    contract's approved base is not ours to trust — refuse before any
    launch or slot claim."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="a1", base_sha="f" * 40,
                      fence=5)
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert "does not match" in str(ei.value)
    att = attempt(env, "att1")
    assert att["state"] == "queued"
    assert free_slots(env, "a1") == 1
    assert not fake_ao.spawn_calls()


def test_ac3_ao_repo_differs_from_sot(env, fake_ao, tmp_path):
    """AC-3/F4: the materialized base is verified in the AO project's
    repo, which may differ from projects.sot_path."""
    head, seed = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    env.conn.execute(
        "UPDATE projects SET sot_path=? WHERE project_id='p1'",
        (str(tmp_path / "elsewhere.git"),))
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                      fence=5)
    out = ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert out["base_branch"] == "scopepilot/att1-base"


def test_ac3_materialize_error_leaves_attempt_untouched(
        env, fake_ao, tmp_path):
    """AC-3/F11: a base-preparation failure happens before the slot
    claim, so the attempt stays queued with no slots held."""
    add_ao_project(fake_ao, "p1", tmp_path / "nonexistent-repo")
    make_account(env, "a1", grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "a1", base_sha="a" * 40)
    insert_ao_attempt(env, "att1", account_id="a1", base_sha="a" * 40,
                      fence=5)
    with pytest.raises(ScopePilotError):
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    att = attempt(env, "att1")
    assert att["state"] == "queued"
    assert att["external_handle"] is None
    assert free_slots(env, "a1") == 1


def test_ac3_eligibility_blocks_disabled_account(env, fake_ao, tmp_path):
    """AC-3/F10: an explicitly assigned account is eligibility-checked —
    a disabled account with a retained grant cannot launch."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                      fence=5)
    accounts.set_enabled(env.conn, "a1", False, now=env.clock.now())
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert "disabled" in str(ei.value)
    assert not fake_ao.spawn_calls()


def test_ac3_eligibility_blocks_drained_account(env, fake_ao, tmp_path):
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                      fence=5)
    accounts.drain(env.conn, "a1", now=env.clock.now())
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert not fake_ao.spawn_calls()


def test_ac3_harness_must_be_authorized_in_ao(env, fake_ao, tmp_path):
    """AC-3/F3: for harnesses without per-session accounts (devin), the
    demonstrable binding is the daemon's single per-agent credential —
    verified via ao agent ls authStatus before launch. 'unknown' fails
    closed."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                      fence=5)
    set_supported(fake_ao, [
        {"id": "claude-code", "label": "Claude Code",
         "authStatus": "authorized"},
        {"id": "devin", "label": "Devin", "authStatus": "unknown"}])
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert "authStatus" in str(ei.value)
    att = attempt(env, "att1")
    assert att["state"] == "queued"
    assert free_slots(env, "a1") == 1
    assert not fake_ao.spawn_calls()


def test_ac3_harness_missing_from_agent_ls_fails(env, fake_ao, tmp_path):
    """AC-3/F3: a harness AO does not even list fails closed."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                      fence=5)
    set_supported(fake_ao, [
        {"id": "claude-code", "label": "Claude Code",
         "authStatus": "authorized"}])
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert not fake_ao.spawn_calls()


def test_ac3_claude_code_account_bound_via_credential_ref(
        env, fake_ao, tmp_path):
    """AC-3/F3: claude-code accepts --account; the enrolled
    credential_ref is verified against `ao account ls` and passed so the
    charged account is the launched account."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_account(env, "cc1", harness="claude-code",
                 credential_ref="device-claude",
                 grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "cc1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="cc1", base_sha=head,
                      fence=5)
    out = ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert out["harness"] == "claude-code"
    spawn = fake_ao.spawn_calls()[0]
    assert spawn[spawn.index("--account") + 1] == "device-claude"
    assert out["ao_account"] == "device-claude"


def test_ac3_ao_account_must_exist_in_account_ls(env, fake_ao, tmp_path):
    """AC-3/F3: an enrolled credential_ref naming an AO account that is
    NOT in `ao account ls` is rejected — the binding must be
    demonstrable, not assumed."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_account(env, "cc1", harness="claude-code",
                 credential_ref="ghost-account",
                 grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "cc1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="cc1", base_sha=head,
                      fence=5)
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert "not enrolled on this host" in str(ei.value)
    assert not fake_ao.spawn_calls()
    assert attempt(env, "att1")["state"] == "queued"


def test_ac3_explicit_ao_account_alone_cannot_bind(
        env, fake_ao, tmp_path):
    """AC-3/F3: an explicit --ao-account WITHOUT an enrolled
    credential_ref is refused — membership in `ao account ls` does not
    prove the ScopePilot account is associated with that credential."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_account(env, "cc1", harness="claude-code",
                 grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "cc1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="cc1", base_sha=head,
                      fence=5)
    for ao_acct in ("bogus-account", "device-claude"):
        with pytest.raises(Conflict) as ei:
            ao_agent.spawn_worker(env.conn, "att1",
                                  ao_account=ao_acct,
                                  now=env.clock.now())
        assert "credential_ref" in str(ei.value)
    assert not fake_ao.spawn_calls()


def test_ac3_ao_account_provider_mismatch_rejected(env, fake_ao,
                                                   tmp_path):
    """AC-3/F3: an AO account for the wrong provider (codex account on a
    claude-code harness) is not a valid binding."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_account(env, "cc1", harness="claude-code",
                 credential_ref="device-codex",
                 grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "cc1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="cc1", base_sha=head,
                      fence=5)
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert "codex" in str(ei.value)
    assert not fake_ao.spawn_calls()


def test_ac3_ao_account_logged_out_rejected(env, fake_ao, tmp_path):
    """AC-3/F3: an AO account whose credential is present but logged out
    is not a usable binding."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_account(env, "cc1", harness="claude-code",
                 credential_ref="device-claude",
                 grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "cc1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="cc1", base_sha=head,
                      fence=5)
    set_ao_accounts(fake_ao, [
        {"id": "device-claude", "provider": "claude", "device": True,
         "kind": "subscription", "default": True,
         "signedIn": False, "loggedIn": False}])
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert "logged in" in str(ei.value)
    assert not fake_ao.spawn_calls()


def test_ac3_account_harness_requires_binding(env, fake_ao, tmp_path):
    """AC-3/F3: for --account-capable harnesses the spawn fails closed
    when no AO account id can be resolved — a path-like credential_ref
    is not a declared AO account id, and an explicit --ao-account cannot
    substitute for the enrolled declaration."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_account(env, "cc1", harness="claude-code",
                 credential_ref="/path/to/cred-file",
                 grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "cc1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="cc1", base_sha=head,
                      fence=5)
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, "att1",
                              ao_account="device-claude",
                              now=env.clock.now())
    assert not fake_ao.spawn_calls()


def test_ac3_ao_account_mismatch_rejected(env, fake_ao, tmp_path):
    """AC-3/F3: an explicit --ao-account that disagrees with the enrolled
    credential is rejected."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_account(env, "cc1", harness="claude-code",
                 credential_ref="device-claude",
                 grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "cc1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="cc1", base_sha=head,
                      fence=5)
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, "att1",
                               ao_account="device-other",
                               now=env.clock.now())
    assert not fake_ao.spawn_calls()


def test_ac3_ao_account_rejected_for_devin(env, fake_ao, tmp_path):
    """AC-3/F3: --ao-account for a harness AO does not support is an
    error, not a silently dropped flag."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                      fence=5)
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, "att1",
                               ao_account="device-claude",
                               now=env.clock.now())
    assert not fake_ao.spawn_calls()


def test_ac3_harness_must_match_enrolled(env, fake_ao, tmp_path):
    """AC-3/F3: the spawned harness must equal the account's enrolled
    harness — for account-less harnesses that equality IS the binding."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                      fence=5)
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, "att1", harness="claude-code",
                               now=env.clock.now())
    assert not fake_ao.spawn_calls()


def test_ac3_queued_non_ao_backend_rejected(env, fake_ao, tmp_path):
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    env.conn.execute(
        "INSERT INTO attempts (attempt_id, project_id, task_id,"
        " task_revision, role, backend, state, created_at, updated_at)"
        " VALUES ('q1', 'p1', 't1', 1, 'worker', 'fake', 'queued', ?, ?)",
        (str(env.clock.now()), str(env.clock.now())))
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, "q1", now=env.clock.now())


def test_ac3_json_spawn_output_parsed(env, fake_ao, tmp_path):
    """AC-3: a JSON-shaped spawn response is tolerated (forward-compat;
    AO 0.15.6 itself has no spawn --json flag)."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                      fence=5)
    set_spawn_mode(fake_ao, "json")
    out = ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert out["session_id"] == "sess-abc123"


def test_ac3_reserved_account_rebind_rejected(env, fake_ao, tmp_path):
    """AC-3/F1: a reserved attempt cannot be silently rebound to a
    different account — hand off instead."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_account(env, "a2", grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, att_id, account_id="a2",
                               now=env.clock.now())
    assert attempt(env, att_id)["state"] == "reserved"
    assert not fake_ao.spawn_calls()


def test_ac3_stopped_attempt_during_spawn_not_resurrected(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-3/F1: if the attempt is stopped/revoked between the claim and
    the session-id write, the CAS refuses to resurrect it and the live
    AO session id is recorded in an event, not lost."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                      fence=5)
    real_parse = ao_agent._parse_session_id

    def stopping_parse(out):
        sid = real_parse(out)
        env.conn.execute(
            "UPDATE attempts SET state='stopped' WHERE attempt_id='att1'")
        return sid

    monkeypatch.setattr(ao_agent, "_parse_session_id", stopping_parse)
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert "sess-abc123" in str(ei.value)
    att = attempt(env, "att1")
    assert att["state"] == "stopped"  # never resurrected
    ev = env.conn.execute(
        "SELECT payload FROM events WHERE kind='ao.session_orphaned'"
    ).fetchone()
    assert ev is not None
    assert json.loads(ev["payload"])["session_id"] == "sess-abc123"


# --------------------------------------------------- AC-1 (F3) extras

def test_ac1_devin_requires_declared_daemon_binding(env, fake_ao,
                                                    tmp_path):
    """AC-1/F3: an account-less harness launches on the daemon's single
    credential — the enrolled ScopePilot account must declare the
    canonical ``ao:<harness>`` binding or the spawn refuses."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                      fence=5)
    env.conn.execute(
        "UPDATE accounts SET credential_ref=NULL WHERE account_id='a1'")
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert "ao:devin" in str(ei.value)
    assert not fake_ao.spawn_calls()
    assert attempt(env, "att1")["state"] == "queued"
    assert free_slots(env, "a1") == 1


def test_ac1_devin_arbitrary_credential_ref_rejected(env, fake_ao,
                                                    tmp_path):
    """AC-1/F3: a credential_ref that is not the canonical ao:<harness>
    token does not demonstrably claim the daemon credential — AO never
    identifies it, so only the declared exclusive claim is safe."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                      fence=5)
    env.conn.execute(
        "UPDATE accounts SET credential_ref='my-devin-key'"
        " WHERE account_id='a1'")
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert not fake_ao.spawn_calls()


def test_ac1_binding_is_exclusive_across_accounts(env, fake_ao, tmp_path):
    """AC-1/F3: two enabled accounts claiming the same AO credential
    would charge separate slots to one actual credential — the launch
    is refused until the other claim is released. An account without an
    ao grant cannot compete for the binding."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_account(env, "a3", harness="devin")  # no grants -> cannot run ao
    make_account(env, "a2", harness="devin",
                 grants=[("p1", "worker", "ao")])  # also claims ao:devin
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                      fence=5)
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert "a2" in str(ei.value)
    assert not fake_ao.spawn_calls()
    # disabling the competing claimant releases the binding
    accounts.set_enabled(env.conn, "a2", False, now=env.clock.now())
    out = ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert out["account_id"] == "a1"
    assert out["harness"] == "devin"


def test_ac1_shared_ao_account_claim_rejected(env, fake_ao, tmp_path):
    """AC-1/F3: two ScopePilot accounts declaring the same AO
    subscription account share one actual credential — refused until
    the rival claim is revoked."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_account(env, "cc2", harness="claude-code",
                 credential_ref="device-claude",
                 grants=[("p1", "worker", "ao")])
    make_account(env, "cc1", harness="claude-code",
                 credential_ref="device-claude",
                 grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "cc1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="cc1", base_sha=head,
                      fence=5)
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert "cc2" in str(ei.value)
    assert not fake_ao.spawn_calls()
    accounts.revoke(env.conn, "cc2", now=env.clock.now())
    out = ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert out["ao_account"] == "device-claude"


def test_ac1_ao_account_flag_confirms_enrolled_id(env, fake_ao, tmp_path):
    """AC-1/F3: --ao-account may CONFIRM the enrolled credential but can
    never pick a different or undeclared one."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_account(env, "cc1", harness="claude-code",
                 credential_ref="device-claude",
                 grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "cc1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="cc1", base_sha=head,
                      fence=5)
    out = ao_agent.spawn_worker(env.conn, "att1",
                                ao_account="device-claude",
                                now=env.clock.now())
    assert out["ao_account"] == "device-claude"
    spawn = fake_ao.spawn_calls()[0]
    assert spawn[spawn.index("--account") + 1] == "device-claude"


# --------------------------------------------------- AC-2 (F5) extras

def test_ac2_disable_refuses_orchestrator_subkey_drift(
        env, fake_ao, tmp_path):
    """AC-2/F5: an external change to orchestrator.agentConfig — with
    agent and rules-file untouched — must refuse disable, not be
    silently overwritten by the snapshot restore."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    ao_agent.enable(env.conn, "p1", now=env.clock.now())
    cfg = fake_ao.get_config("p1")
    cfg["orchestrator"]["agentConfig"] = {"external": True}
    fake_ao.set_config("p1", cfg)
    with pytest.raises(Conflict):
        ao_agent.disable(env.conn, "p1", now=env.clock.now())
    assert fake_ao.get_config("p1")["orchestrator"]["agentConfig"] == \
        {"external": True}
    assert not any("--config-json" in c for c in fake_ao.calls())


def test_ac2_disable_refuses_orchestrator_rules_drift(
        env, fake_ao, tmp_path):
    """AC-2/F5: an external change to top-level orchestratorRules is
    also refused — the install check covers ALL orchestrator keys."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    ao_agent.enable(env.conn, "p1", now=env.clock.now())
    cfg = fake_ao.get_config("p1")
    cfg["orchestratorRules"] = "external rules"
    fake_ao.set_config("p1", cfg)
    with pytest.raises(Conflict):
        ao_agent.disable(env.conn, "p1", now=env.clock.now())
    assert fake_ao.get_config("p1")["orchestratorRules"] == \
        "external rules"
    assert not any("--config-json" in c for c in fake_ao.calls())


def test_ac2_disable_never_erases_concurrent_external_write(
        env, fake_ao, tmp_path):
    """AC-2/F5 (fail-closed CAS): AO 0.15.6 has no config CAS, so the
    restore is a daemon-side field-flag merge — an external write
    landing INSIDE the set-config boundary (after our last read) is
    merged, never erased by a whole-config replace. Fails under the
    old --config-json restore, which clobbered the patch."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    ao_agent.enable(env.conn, "p1", now=env.clock.now())
    st = fake_ao.state()
    st["set_config_external_patch"] = {"externalKey": {"raced": 1}}
    fake_ao.save(st)
    out = ao_agent.disable(env.conn, "p1", now=env.clock.now())
    assert out["enabled"] is False
    cfg = fake_ao.get_config("p1")
    assert cfg["externalKey"] == {"raced": 1}  # racing write survived
    assert cfg["orchestrator"]["agent"] == "other-orch"  # restore landed
    assert "orchestratorRulesFile" not in cfg
    assert not any("--config-json" in c for c in fake_ao.calls())


def test_ac2_disable_fails_closed_on_concurrent_orch_write(
        env, fake_ao, tmp_path):
    """AC-2/F5: an external write to an orchestrator-adjacent key inside
    the set-config boundary survives the merge (we never name it) — and
    the post-write verify against the recorded prev fails closed: the
    record is retained, no ao.disabled marker is written, and a retry
    refuses rather than erasing the foreign change."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    ao_agent.enable(env.conn, "p1", now=env.clock.now())
    st = fake_ao.state()
    st["set_config_external_patch"] = {
        "orchestratorRules": "external mid-write rules"}
    fake_ao.save(st)
    with pytest.raises(ScopePilotError) as ei:
        ao_agent.disable(env.conn, "p1", now=env.clock.now())
    assert "could not be verified" in str(ei.value)
    cfg = fake_ao.get_config("p1")
    # the foreign write survived — never erased
    assert cfg["orchestratorRules"] == "external mid-write rules"
    # our leaf restore did land (merge), but the record is NOT closed
    assert cfg["orchestrator"]["agent"] == "other-orch"
    assert env.conn.execute(
        "SELECT 1 FROM events WHERE kind='ao.disabled'").fetchone() \
        is None
    assert env.conn.execute(
        "SELECT 1 FROM events WHERE kind='ao.restore_unverified'"
    ).fetchone() is not None
    # retry fails closed: live matches neither install nor recorded prev
    with pytest.raises(Conflict):
        ao_agent.disable(env.conn, "p1", now=env.clock.now())
    assert fake_ao.get_config("p1")["orchestratorRules"] == \
        "external mid-write rules"


def test_ac2_disable_fails_closed_when_restore_unverifiable(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-2/F5 (set): when the post-write re-read cannot verify the
    restore, disable fails closed — no ao.disabled marker, an
    ao.restore_unverified event is recorded, and a clean retry can
    still close the record."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    original_cfg = fake_ao.get_config("p1")
    ao_agent.enable(env.conn, "p1", now=env.clock.now())
    real_project = ao_agent._project
    calls = {"n": 0}

    def lying_read(pid):
        proj = real_project(pid)
        calls["n"] += 1
        # call 1 is the record-selection read, call 2 the pre-merge
        # compare re-read (C2-1), call 3 the post-write verification
        if calls["n"] == 3:  # the post-write verification read
            proj["config"]["orchestratorRules"] = {"tampered": True}
        return proj

    monkeypatch.setattr(ao_agent, "_project", lying_read)
    with pytest.raises(ScopePilotError) as ei:
        ao_agent.disable(env.conn, "p1", now=env.clock.now())
    assert "could not be verified" in str(ei.value)
    assert fake_ao.get_config("p1") == original_cfg  # restore did land
    assert env.conn.execute(
        "SELECT 1 FROM events WHERE kind='ao.disabled'").fetchone() \
        is None
    assert env.conn.execute(
        "SELECT 1 FROM events WHERE kind='ao.restore_unverified'"
    ).fetchone() is not None
    # retry with an honest read verifies the (already restored) state
    # and closes the marker
    monkeypatch.setattr(ao_agent, "_project", real_project)
    out = ao_agent.disable(env.conn, "p1", now=env.clock.now())
    assert out["enabled"] is False


def test_ac2_enable_refuses_unverified_install(env, fake_ao, tmp_path):
    """AC-2/F5+F12: set-config reporting success without leaving the
    recorded install is NOT an enable — the pending snapshot is kept
    for recovery and a retry still preserves the true original."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    set_config_mode(fake_ao, "noapply")
    with pytest.raises(ScopePilotError) as ei:
        ao_agent.enable(env.conn, "p1", now=env.clock.now())
    assert "pending" in str(ei.value)
    st = ao_agent.status(env.conn, "p1")
    assert st["enabled"] is False
    assert st["pending_install"] is False  # nothing landed
    set_config_mode(fake_ao, "ok")
    out = ao_agent.enable(env.conn, "p1", now=env.clock.now())
    assert out["enabled"] is True


# --------------------------------------------------- AC-3 (F12) tests

def test_ac3_reenable_pending_install_recoverable_by_disable(
        env, fake_ao, tmp_path):
    """AC-3/F12: enable(A) then re-enable(B) whose set-config lands but
    reports failure leaves live == pending install B. status reports
    pending_install (not enabled) and disable restores the ORIGINAL
    config — the newer pending record supersedes the stale enabled
    record."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    original_cfg = fake_ao.get_config("p1")
    ao_agent.enable(env.conn, "p1", now=env.clock.now())
    set_config_mode(fake_ao, "apply-fail")
    with pytest.raises(ScopePilotError):
        ao_agent.enable(env.conn, "p1", harness="codex",
                        now=env.clock.now())
    assert fake_ao.get_config("p1")["orchestrator"]["agent"] == "codex"
    set_config_mode(fake_ao, "ok")
    st = ao_agent.status(env.conn, "p1")
    assert st["enabled"] is False
    assert st["pending_install"] is True
    out = ao_agent.disable(env.conn, "p1", now=env.clock.now())
    assert out["enabled"] is False
    assert fake_ao.get_config("p1") == original_cfg


def test_ac3_reenable_pending_never_applied_disable_uses_active(
        env, fake_ao, tmp_path):
    """AC-3/F12: a failed re-enable that never landed leaves live ==
    install A; disable restores via the still-matching enabled record
    even though a newer pending record exists."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    original_cfg = fake_ao.get_config("p1")
    ao_agent.enable(env.conn, "p1", now=env.clock.now())
    set_config_mode(fake_ao, "fail")  # rejected before applying
    with pytest.raises(ScopePilotError):
        ao_agent.enable(env.conn, "p1", harness="codex",
                        now=env.clock.now())
    assert fake_ao.get_config("p1")["orchestrator"]["agent"] == \
        "claude-code"  # install A untouched
    set_config_mode(fake_ao, "ok")
    out = ao_agent.disable(env.conn, "p1", now=env.clock.now())
    assert out["enabled"] is False
    assert fake_ao.get_config("p1") == original_cfg


def test_ac3_reenable_retry_after_ambiguous_enable(
        env, fake_ao, tmp_path):
    """AC-3/F12: retrying enable after the ambiguous re-enable reuses
    the pending install and still restores the ORIGINAL pre-ScopePilot
    config on disable."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    original_cfg = fake_ao.get_config("p1")
    ao_agent.enable(env.conn, "p1", now=env.clock.now())
    set_config_mode(fake_ao, "apply-fail")
    with pytest.raises(ScopePilotError):
        ao_agent.enable(env.conn, "p1", harness="codex",
                        now=env.clock.now())
    set_config_mode(fake_ao, "ok")
    out = ao_agent.enable(env.conn, "p1", harness="codex",
                          now=env.clock.now())
    assert out["enabled"] is True and out["harness"] == "codex"
    row = env.conn.execute(
        "SELECT payload FROM events WHERE kind='ao.enabled'"
        " ORDER BY event_id DESC LIMIT 1").fetchone()
    saved = json.loads(row["payload"])
    assert saved["harness"] == "codex"
    assert saved["prev_orch_keys"]["orchestrator"] == \
        original_cfg["orchestrator"]
    ao_agent.disable(env.conn, "p1", now=env.clock.now())
    assert fake_ao.get_config("p1") == original_cfg


# ------------------------------------------------- C2 corrections

def test_ac2_disable_reread_refuses_leaf_drift(env, fake_ao, tmp_path,
                                               monkeypatch):
    """AC-2/C2-1: an external write to a leaf WE restore
    (orchestrator.agent) landing between the record check and the
    merge is detected by the pre-restore re-read — disable refuses
    instead of overwriting it. Without the re-read the restore
    silently clobbers the raced value and reports success."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    ao_agent.enable(env.conn, "p1", now=env.clock.now())
    real_project = ao_agent._project
    calls = {"n": 0}

    def racing_read(pid):
        proj = real_project(pid)
        calls["n"] += 1
        if calls["n"] == 1:
            # external write lands after the first (record-selection)
            # read, before the restore's compare read
            cfg = fake_ao.get_config("p1")
            cfg["orchestrator"]["agent"] = "externally-raced"
            fake_ao.set_config("p1", cfg)
        return proj

    monkeypatch.setattr(ao_agent, "_project", racing_read)
    with pytest.raises(Conflict):
        ao_agent.disable(env.conn, "p1", now=env.clock.now())
    cfg = fake_ao.get_config("p1")
    assert cfg["orchestrator"]["agent"] == "externally-raced"
    sc = [c for c in fake_ao.calls() if c[:2] == ["project", "set-config"]]
    assert not any("--orchestrator-agent" in c for c in sc[1:])
    assert env.conn.execute(
        "SELECT 1 FROM events WHERE kind='ao.disabled'").fetchone() \
        is None


def test_ac2_disable_reread_closes_manual_restore(env, fake_ao,
                                                  tmp_path, monkeypatch):
    """AC-2/C2-1: if an operator's manual restore lands between the two
    reads, the re-read recognizes live == recorded prev and closes the
    marker WITHOUT issuing a restore write."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    original_cfg = fake_ao.get_config("p1")
    ao_agent.enable(env.conn, "p1", now=env.clock.now())
    real_project = ao_agent._project
    calls = {"n": 0}

    def restoring_read(pid):
        proj = real_project(pid)
        calls["n"] += 1
        if calls["n"] == 1:
            fake_ao.set_config("p1", original_cfg)
        return proj

    monkeypatch.setattr(ao_agent, "_project", restoring_read)
    out = ao_agent.disable(env.conn, "p1", now=env.clock.now())
    assert out["enabled"] is False
    sc = [c for c in fake_ao.calls() if c[:2] == ["project", "set-config"]]
    # only the enable's set-config ran; no restore write was needed
    assert len(sc) == 1
    assert fake_ao.get_config("p1") == original_cfg


def test_ac1_binding_whitespace_equivalent_rejected(env, fake_ao,
                                                    tmp_path):
    """AC-1/C2-2: a competitor declaring the same AO credential with
    padding whitespace (' ao:devin ') is the SAME claim — the
    normalized exclusivity check must refuse the launch. Without
    normalization the raw comparison misses it and the spawn proceeds,
    charging two accounts to one credential."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_account(env, "a2", harness="devin",
                 credential_ref=" ao:devin ",
                 grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                      fence=5)
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert "a2" in str(ei.value)
    assert not fake_ao.spawn_calls()


@pytest.mark.parametrize("live_state", ["reserved", "running",
                                        "quarantined"])
def test_ac1_binding_retained_while_prior_attempt_live(
        env, fake_ao, tmp_path, live_state):
    """AC-1/C2-3: disabling the competing claimant does NOT release its
    credential claim while a live AO attempt may still consume it —
    only after the attempt resolves may the binding pass. Without the
    live-attempt check a disabled competitor is skipped entirely."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_account(env, "a2", harness="devin",
                 grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att-live", account_id="a2",
                      state=live_state, base_sha=head, fence=6)
    accounts.set_enabled(env.conn, "a2", False, now=env.clock.now())
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                      fence=5)
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert "a2" in str(ei.value)
    assert not fake_ao.spawn_calls()
    # once the live attempt resolves the claim is released
    env.conn.execute(
        "UPDATE attempts SET state='stopped' WHERE attempt_id='att-live'")
    out = ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert out["account_id"] == "a1"


def test_ac1_binding_released_after_terminal_attempt(env, fake_ao,
                                                     tmp_path):
    """AC-1/C2-3: a disabled competitor whose AO attempt is already in a
    terminal state does NOT retain the claim — its session provably
    ended."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_account(env, "a2", harness="devin",
                 grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att-dead", account_id="a2", state="stopped",
                      base_sha=head, fence=6)
    accounts.set_enabled(env.conn, "a2", False, now=env.clock.now())
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                      fence=5)
    out = ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert out["account_id"] == "a1"


def test_ac4_spawn_output_loose_token_refused(env, fake_ao):
    """AC-4/C2-4: output that merely CONTAINS a session-id-looking token
    — not the documented contract line — is refused rather than
    recorded as the session handle. Fails with the removed loose-token
    fallback, which accepted any trailing hex/sess-* word."""
    with pytest.raises(ScopePilotError):
        ao_agent._parse_session_id("done: 0123456789abcdef\n")
    with pytest.raises(ScopePilotError):
        ao_agent._parse_session_id("session sess-xyz9 started\n")


# ------------------------------------------------- AC-F13

def test_f13_rules_forbid_direct_ao_spawn(env, fake_ao):
    """AC-F13 (rules): the orchestrator rules installed by `ao enable`
    allow worker spawns ONLY through `scopepilot ao spawn-worker` —
    direct `ao spawn` is forbidden. The fallback content matches the
    packaged template byte for byte."""
    content = ao_agent.RULES_TEMPLATE_PATH.read_text()
    assert content == ao_agent.DEFAULT_RULES_CONTENT
    assert "scopepilot ao spawn-worker" in content
    assert "ao spawn --kind" not in content


def test_f13_unaccounted_session_quarantined_alerted_once(
        env, fake_ao, tmp_path):
    """AC-F13: a fake `ao` reporting an extra session -> the tick
    records ao.unaccounted_session, quarantines a shadow attempt
    holding the matched account's slot and raises the owner alert —
    and a repeated tick does not alert again."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    helpers.make_project(env, "p1")
    make_account(env, "a1", harness="devin",
                 grants=[("p1", "worker", "ao")])
    set_live_sessions(fake_ao, [live_session("sess-rogue")])
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["unaccounted_sessions"] == ["sess-rogue"]
    shadow = attempt(env, "ao-foreign-sess-rogue")
    assert shadow["state"] == "quarantined"
    assert shadow["account_id"] == "a1"
    assert shadow["external_handle"] == "sess-rogue"
    assert free_slots(env, "a1") == 0
    kinds = [r["kind"] for r in env.conn.execute(
        "SELECT kind FROM events WHERE kind LIKE 'ao.%'")]
    assert kinds.count("ao.unaccounted_session") == 1
    assert kinds.count("ao.owner_alert") == 1
    # a repeated tick keeps the hold but neither records nor alerts again
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["unaccounted_sessions"] == ["sess-rogue"]
    kinds = [r["kind"] for r in env.conn.execute(
        "SELECT kind FROM events WHERE kind LIKE 'ao.%'")]
    assert kinds.count("ao.unaccounted_session") == 1
    assert kinds.count("ao.owner_alert") == 1
    assert free_slots(env, "a1") == 0


def test_f13_shadow_released_when_session_ends(env, fake_ao, tmp_path):
    """AC-F13: once the foreign session disappears the next tick
    releases the held slot and closes the shadow record."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    helpers.make_project(env, "p1")
    make_account(env, "a1", harness="devin",
                 grants=[("p1", "worker", "ao")])
    set_live_sessions(fake_ao, [live_session("sess-rogue")])
    ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert free_slots(env, "a1") == 0
    set_live_sessions(fake_ao, [])
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["unaccounted_sessions"] == []
    assert st["resolved_sessions"] == ["sess-rogue"]
    shadow = attempt(env, "ao-foreign-sess-rogue")
    assert shadow["state"] == "stopped"
    assert free_slots(env, "a1") == 1
    assert env.conn.execute(
        "SELECT 1 FROM events WHERE kind='ao.unaccounted_session_end'"
    ).fetchone() is not None


def test_f13_unidentifiable_session_holds_worker_slot(
        env, fake_ao, tmp_path):
    """AC-F13: a session whose harness maps to no single claiming
    account charges a global worker slot instead (the ruling's
    fallback)."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    helpers.make_project(env, "p1")
    make_account(env, "a1", harness="devin",
                 grants=[("p1", "worker", "ao")])
    set_live_sessions(fake_ao, [
        live_session("sess-rogue", harness="unknown-harness")])
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["unaccounted_sessions"] == ["sess-rogue"]
    shadow = attempt(env, "ao-foreign-sess-rogue")
    assert shadow["state"] == "quarantined"
    assert shadow["account_id"] is None
    assert free_slots(env, "a1") == 1  # account slot untouched
    free_workers = env.conn.execute(
        "SELECT COUNT(*) FROM worker_slots WHERE attempt_id IS NULL"
    ).fetchone()[0]
    assert free_workers == 1  # one of two worker slots held


def test_f13_known_and_scopepilot_sessions_skipped(env, fake_ao,
                                                   tmp_path):
    """AC-F13: sessions whose id is a recorded attempt handle, on a
    ScopePilot attempt branch, terminated, or orchestrator-role are
    NOT unaccounted capacity."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    helpers.make_project(env, "p1")
    make_account(env, "a1", harness="devin",
                 grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "a1")
    insert_ao_attempt(env, "att1", account_id="a1", state="running",
                      fence=5)
    env.conn.execute(
        "UPDATE attempts SET external_handle='sess-ours'"
        " WHERE attempt_id='att1'")
    set_live_sessions(fake_ao, [
        live_session("sess-ours"),            # recorded handle
        live_session("sess-inflight",
                     branch="scopepilot/att1/abc123def456"),
        live_session("sess-base",
                     branch="scopepilot/att1-base"),
        live_session("sess-term", terminated=True),
        live_session("scopepilot-orch", role="orchestrator"),
    ])
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["unaccounted_sessions"] == []
    assert free_slots(env, "a1") == 1
    assert env.conn.execute(
        "SELECT 1 FROM events WHERE kind='ao.unaccounted_session'"
    ).fetchone() is None


def test_f13_reconcile_still_quarantines_shadow(env, fake_ao, tmp_path):
    """AC-F13: a coordinator reconcile keeps the foreign-session shadow
    quarantined and re-binds its slot — the same invariant as any
    quarantined attempt."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    helpers.make_project(env, "p1")
    make_account(env, "a1", harness="devin",
                 grants=[("p1", "worker", "ao")])
    set_live_sessions(fake_ao, [live_session("sess-rogue")])
    ao_agent.status(env.conn, "p1", now=env.clock.now())
    env.conn.execute(  # simulate a stripped hold
        "UPDATE account_slots SET attempt_id=NULL"
        " WHERE attempt_id='ao-foreign-sess-rogue'")
    report = scheduler.reconcile(env.conn, {"fake": env.runner},
                                 now=env.clock.now())
    assert "ao-foreign-sess-rogue" in report["quarantined"]
    shadow = attempt(env, "ao-foreign-sess-rogue")
    assert shadow["state"] == "quarantined"
    assert free_slots(env, "a1") == 0  # hold re-bound


def test_f13_over_capacity_blocks_reservations_until_end(
        env, fake_ao, tmp_path):
    """AC-F13: at full account capacity the shadow cannot take a slot —
    ao.over_capacity is recorded and the durable hold (a pending
    dispatch intent) makes the next freed slot go to the shadow before
    any new reservation can claim it, so reservations stay blocked
    until the session ends. Without the intent a freed slot would go
    to a new reservation while the rogue session still lives."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    helpers.make_project(env, "p1")
    make_account(env, "a1", harness="devin",
                 grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "a1")
    occupied_slot(env, "a1")  # the only account slot is already held
    set_live_sessions(fake_ao, [live_session("sess-rogue")])
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["unaccounted_sessions"] == ["sess-rogue"]
    assert st["over_capacity_sessions"] == ["sess-rogue"]
    shadow = attempt(env, "ao-foreign-sess-rogue")
    assert shadow["state"] == "quarantined"
    assert shadow["account_id"] == "a1"
    ev = env.conn.execute(
        "SELECT payload FROM events WHERE kind='ao.over_capacity'"
    ).fetchone()
    p = json.loads(ev["payload"])
    assert p["session_id"] == "sess-rogue"
    assert p["account_id"] == "a1"
    assert p["slot_class"] == "account"
    # a repeated tick neither duplicates the event nor binds a slot
    ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='ao.over_capacity'"
    ).fetchone()[0] == 1
    assert not ao_agent._shadow_slot_held(
        env.conn, "ao-foreign-sess-rogue")
    # free the slot while the rogue session still lives: the durable
    # hold re-binds it to the shadow inside reserve, before account
    # selection — the new reservation is refused capacity-full
    env.conn.execute(
        "UPDATE account_slots SET attempt_id=NULL"
        " WHERE attempt_id='other-att'")
    env.conn.execute(
        "UPDATE attempts SET state='stopped' WHERE attempt_id='other-att'")
    task = helpers.task_row(env, "t1")
    with tx(env.conn):
        att, reason = scheduler.reserve(env.conn, task,
                                        now=env.clock.now())
    assert att is None and "capacity-full" in str(reason)
    held = env.conn.execute(
        "SELECT attempt_id FROM account_slots WHERE account_id='a1'"
        " AND attempt_id IS NOT NULL").fetchone()
    assert held["attempt_id"] == "ao-foreign-sess-rogue"
    # the session ends -> hold released, intent closed, reserve unblocked
    set_live_sessions(fake_ao, [])
    ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert attempt(env, "ao-foreign-sess-rogue")["state"] == "stopped"
    intent = env.conn.execute(
        "SELECT status FROM dispatch_intents"
        " WHERE attempt_id='ao-foreign-sess-rogue'").fetchone()
    assert intent["status"] == "abandoned"
    with tx(env.conn):
        att, reason = scheduler.reserve(env.conn, task,
                                        now=env.clock.now())
    assert att is not None, reason


def test_f13_worker_slot_over_capacity_blocks_reservation(
        env, fake_ao, tmp_path):
    """AC-F13: an unattributable foreign session falls back to a global
    worker slot; at full worker capacity the durable hold re-binds the
    next freed worker slot ahead of a new reservation."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo)
    helpers.make_project(env, "p1")
    make_account(env, "a1", harness="devin",
                 grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "a1")
    for i in (1, 2):  # occupy both global worker slots
        env.conn.execute(
            "INSERT INTO attempts (attempt_id, project_id, task_id,"
            " task_revision, role, backend, account_id, state,"
            " created_at, updated_at) VALUES ('w%d', 'p1', 't1', 1,"
            " 'worker', 'fake', 'a1', 'running', ?, ?)" % i,
            (str(env.clock.now()), str(env.clock.now())))
        env.conn.execute(
            "UPDATE worker_slots SET attempt_id='w%d' WHERE ordinal=("
            " SELECT min(ordinal) FROM worker_slots"
            " WHERE attempt_id IS NULL)" % i)
    set_live_sessions(fake_ao, [
        live_session("sess-rogue", harness="unknown-harness")])
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["over_capacity_sessions"] == ["sess-rogue"]
    shadow = attempt(env, "ao-foreign-sess-rogue")
    assert shadow["account_id"] is None
    ev = env.conn.execute(
        "SELECT payload FROM events WHERE kind='ao.over_capacity'"
    ).fetchone()
    assert json.loads(ev["payload"])["slot_class"] == "worker"
    # free one worker slot while the session lives: the durable hold
    # re-binds it to the shadow, not to a new reservation
    env.conn.execute(
        "UPDATE worker_slots SET attempt_id=NULL WHERE attempt_id='w1'")
    with tx(env.conn):
        scheduler._restore_pending_quarantines(env.conn)
    held = {r["attempt_id"] for r in env.conn.execute(
        "SELECT attempt_id FROM worker_slots"
        " WHERE attempt_id IS NOT NULL")}
    assert held == {"w2", "ao-foreign-sess-rogue"}
    task = helpers.task_row(env, "t1")
    with pytest.raises(Conflict):
        with tx(env.conn):
            scheduler.reserve(env.conn, task, now=env.clock.now())
    # session ends -> hold released, intent closed, reserve unblocked
    set_live_sessions(fake_ao, [])
    ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert attempt(env, "ao-foreign-sess-rogue")["state"] == "stopped"
    with tx(env.conn):
        att, reason = scheduler.reserve(env.conn, task,
                                        now=env.clock.now())
    assert att is not None, reason


# ------------------------------------------------- D-38 (F3/C2-A1)

def _spawn_packet(fake):
    spawn = fake.spawn_calls()[-1]
    return json.loads(
        spawn[spawn.index("--prompt") + 1].rsplit("\n", 1)[-1])


def test_d38_claude_code_charge_equals_enrolled_identity(
        env, fake_ao, tmp_path):
    """D-38/F3/C2-A1: the credential the daemon bills for the spawn is
    provably the identity bound to the selected ScopePilot account —
    asserted on the fake daemon's argv (--account) and its account
    store. For account-capable harnesses the billed identity IS the
    enrolled credential_ref."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_account(env, "cc1", harness="claude-code",
                 credential_ref="device-claude",
                 grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "cc1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="cc1", base_sha=head,
                      fence=5)
    out = ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    charge = fake_ao.state()["spawn_charges"][-1]
    assert charge["account"] == "device-claude"
    assert charge["credential"] == "device-claude"
    assert charge["harness"] == "claude-code"
    assert charge["packet_account"] == "cc1"
    spawn = fake_ao.spawn_calls()[0]
    assert spawn[spawn.index("--account") + 1] == "device-claude"
    pkt = _spawn_packet(fake_ao)
    assert pkt["ao_account"] == "device-claude"
    assert pkt["credential_binding"] == "device-claude"
    assert pkt["account_id"] == "cc1"
    assert out["ao_account"] == "device-claude"


def test_d38_devin_charges_daemon_per_agent_credential(
        env, fake_ao, tmp_path):
    """D-38/F3/C2-A1: devin has no --account; the daemon bills its
    single per-agent devin credential — the identity the selected
    ScopePilot account claims exclusively as credential_ref 'ao:devin'.
    Proven via the recorded charge and the per-agent credential store
    located through env (AO_FAKE_STATE)."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                      fence=5)
    ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    st = fake_ao.state()
    charge = st["spawn_charges"][-1]
    # the billed identity is the daemon's ONLY devin credential — the
    # one the canonical 'ao:devin' binding names; no per-session
    # account was passed
    assert charge["account"] is None
    assert charge["credential"] == st["agent_credentials"]["devin"]
    assert charge["harness"] == "devin"
    assert charge["packet_account"] == "a1"
    spawn = fake_ao.spawn_calls()[0]
    assert "--account" not in spawn
    pkt = _spawn_packet(fake_ao)
    assert pkt["credential_binding"] == "ao:devin"
    assert pkt["ao_account"] is None
    assert pkt["account_id"] == "a1"
    enrolled = env.conn.execute(
        "SELECT credential_ref FROM accounts WHERE account_id='a1'"
    ).fetchone()
    assert enrolled["credential_ref"] == "ao:devin"


def test_d38_binding_mismatch_refused_daemon_side(env, fake_ao):
    """D-38/F3/C2-A1: a spawn whose packet declares a binding that does
    not match the credential the daemon would bill is refused — the
    assertion holds even if a bad packet ever reached the daemon.
    ScopePilot never sends one; this proves the check exists."""
    pkt = {"account_id": "cc1", "ao_account": "device-claude",
           "credential_binding": "device-codex"}  # not the billed id
    prompt = "work\n" + json.dumps(pkt)
    with pytest.raises(ScopePilotError) as ei:
        ao_agent.run_ao(
            ["spawn", "--project", "p1", "--kind", "worker",
             "--harness", "claude-code", "--branch", "b", "--name", "n",
             "--prompt", prompt, "--account", "device-claude"])
    assert getattr(ei.value, "post_exec", False) is True
    assert not fake_ao.state().get("spawn_charges")


def test_d38_unenrolled_account_refused_daemon_side(env, fake_ao):
    """D-38: the daemon refuses to bill an --account id absent from its
    account store — ScopePilot's `ao account ls` check is the first
    gate; this proves the daemon-side check catches what slips."""
    with pytest.raises(ScopePilotError) as ei:
        ao_agent.run_ao(
            ["spawn", "--project", "p1", "--kind", "worker",
             "--harness", "claude-code", "--branch", "b", "--name",
             "n", "--prompt", "x", "--account", "ghost-acct"])
    assert getattr(ei.value, "post_exec", False) is True
    assert not fake_ao.state().get("spawn_charges")


def test_d38_spawn_without_daemon_credential_quarantines(
        env, fake_ao, tmp_path):
    """D-38/F3/C2-A1 (boundary): when the daemon holds no credential for
    the bound harness the spawn fails post-exec — ambiguous — so the
    attempt is quarantined keeping slots, never released."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="a1", base_sha=head,
                      fence=5)
    set_agent_credentials(fake_ao, {})  # authStatus still 'authorized'
    with pytest.raises(ScopePilotError):
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    att = attempt(env, "att1")
    assert att["state"] == "quarantined"
    assert free_slots(env, "a1") == 0
    assert not fake_ao.state().get("spawn_charges")


# ------------------------------------------------- C2-A2

def test_c2a2_empty_field_flag_readback_removes_field(
        env, fake_ao, tmp_path):
    """AC-2/C2-A2: an empty field-flag value removes the field — the
    `ao project get` READBACK shows the key absent, never "" (the
    pinned binary's `,omitempty` tags; the live non-mutating probe
    showed "" is transmitted unchanged). disable relies on this to
    drop a previously-unset orchestratorRulesFile."""
    repo = tmp_path / "repo"
    repo.mkdir()
    add_ao_project(fake_ao, "p1", repo, with_orchestrator=False)
    ao_agent.enable(env.conn, "p1", now=env.clock.now())
    live = ao_agent._project("p1")  # readback shows the written value
    assert live["config"]["orchestratorRulesFile"] == \
        ao_agent.DEFAULT_REPO_RULES_RELPATH
    ao_agent.disable(env.conn, "p1", now=env.clock.now())
    sc = [c for c in fake_ao.calls()
          if c[:2] == ["project", "set-config"]]
    last = sc[-1]
    # the "" restore values reach the daemon exactly as empty strings
    assert last[last.index("--orchestrator-agent") + 1] == ""
    assert last[last.index("--orchestrator-rules-file") + 1] == ""
    # readback: the keys are ABSENT — not "" — and the emptied
    # orchestrator object is itself omitted
    cfg = ao_agent._project("p1")["config"]
    assert "orchestratorRulesFile" not in cfg
    assert "orchestrator" not in cfg
