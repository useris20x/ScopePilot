"""Unit tests for the Orchestrator.inc (AO) integration — M9D re-plan
(owner decision D-41): AO 0.15.6 is the worker runtime ONLY, and the
allowed runtime command set is exactly ``ao spawn``, ``ao session ls``
and ``ao session kill``.

Every test names the AC it covers:

- AC-1: ``scopepilot ao spawn-worker`` launches only a RESERVED attempt
  whose fence is current, binding the reserved ScopePilot account. The
  credential AO charges is provably that account's declared AO
  reference: the documented ``ao spawn --account`` flag exists for
  claude-code/codex ONLY — every other harness is refused before spawn
  (F1), and an absent or mismatched credential_ref refuses with no
  silent default.
- AC-2: AO 0.15.6 has NO documented spawn stdout schema and no spawn
  --json mode, so stdout is NEVER parsed — the session id is bound only
  from the documented ``ao session ls`` row on the attempt's dedicated
  --branch. Absent or ambiguous evidence is an unknown response: the
  attempt quarantines and holds its slots (fail closed).
- AC-4: ``scopepilot ao sessions`` lists recorded sessions via
  read-only ``ao session ls``; an unrecorded session produces exactly
  ONE ``ao.owner_alert`` event per session id — warning only, no
  shadow attempts, no slot holds — and a spoofed
  ``scopepilot/<attempt>`` branch still warns unless the named attempt
  is genuinely in flight.
- AC-5: the ``ao_agent`` backend is runtime-only — orchestrator-mode
  enable/disable entry points, config snapshot/restore and
  ``templates/ao`` are gone, and no code path in the module builds a
  ``set-config``, ``--config-json`` or ``--clear`` argv or calls a
  verb outside the allowed set. The CLI's ``ao enable|disable|status``
  are the separate M11/D-161 rules adapter (scopepilot/ao_adapter),
  never the ``ao_agent`` runtime.

All `ao` invocations go to a fake executable on AO_BIN that records
argv calls and answers from a JSON state file — no live AO daemon, no
live spawn. The fake models the documented AO 0.15.6 surface: a
successful spawn registers a live worker session row (the
``ao session ls --project <id> --json`` {data, meta} envelope is the
verified live shape), ``session kill`` terminates one, and the
daemon-side credential checks (--account ∈ the account store,
provider matches the harness, loggedIn, AGENT_ACCOUNT_UNSUPPORTED for
other harnesses) refuse a spawn whose embedded ScopePilot packet
declares any other binding (D-38).
"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent))

import helpers
from scopepilot import accounts, ao_agent, gitops, scheduler
from scopepilot import policy as policy_mod
from scopepilot.db import record_event, tx
from scopepilot.errors import Conflict, FenceError, ScopePilotError


FAKE_AO_SCRIPT = """#!/usr/bin/env python3
import json, os, sys, time

state_path = os.environ["AO_FAKE_STATE"]
with open(state_path) as f:
    st = json.load(f)
with open(st["log"], "a") as f:
    f.write(json.dumps(sys.argv[1:]) + "\\n")
args = sys.argv[1:]

ACCOUNT_PROVIDERS = {"claude-code": "claude", "codex": "codex"}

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

def spawned_session():
    # The daemon registers a live worker session — the documented
    # `ao session ls` evidence ScopePilot binds the handle from.
    return {"id": st["session_id"], "projectId": opt("--project"),
            "role": opt("--kind", "worker"), "status": "working",
            "harness": opt("--harness"), "branch": opt("--branch"),
            "name": opt("--name"), "prs": [], "isTerminated": False,
            "provisionState": "ready"}

if st.get("force_stdout") is not None:
    print(st["force_stdout"]); sys.exit(0)

if args[:2] == ["agent", "ls"]:
    emit({"supported": st.get("supported", [])})

if args[:2] == ["account", "ls"]:
    emit({"accounts": st.get("accounts", [])})

if args[:2] == ["project", "get"]:
    proj = st["projects"].get(args[2])
    if proj is None:
        fail("project %s not found" % args[2], 3)
    emit({"status": "ok", "project": proj})

if args[:2] == ["session", "ls"]:
    proj = opt("--project")
    rows = [s for s in st.get("live_sessions", [])
            if proj is None or s.get("projectId") == proj]
    emit({"data": rows, "meta": {"hiddenTerminatedCount": 0,
                                 "hiddenOrchestratorCount": 0}})

if args[:2] == ["session", "kill"]:
    sid = args[2]
    proj = opt("--project")
    for s in st.get("live_sessions", []):
        if s.get("id") == sid and (proj is None
                                   or s.get("projectId") == proj):
            s["isTerminated"] = True
            s["status"] = "terminated"
            save()
            emit({"status": "ok"})
    fail("session %s not found" % sid, 3)

if args[0] == "spawn":
    # Daemon-side charge identity (D-38): --account bills that
    # subscription account — claude-code/codex harnesses only,
    # AGENT_ACCOUNT_UNSUPPORTED otherwise — while any other --harness
    # charges the daemon's single per-agent credential, held in the
    # "agent_credentials" store it never exposes. A spawn whose
    # ScopePilot packet claims a different binding is refused.
    if "--harness" in args or "--account" in args:
        h = opt("--harness", "")
        acct = opt("--account")
        if acct is not None:
            if h not in ACCOUNT_PROVIDERS:
                fail("spawn: AGENT_ACCOUNT_UNSUPPORTED for harness %s"
                     % h, 9)
            entry = next((a for a in st.get("accounts", [])
                          if a.get("id") == acct), None)
            if entry is None:
                fail("spawn: account %s is not enrolled on this daemon"
                     % acct, 9)
            if entry.get("provider") != ACCOUNT_PROVIDERS[h]:
                fail("spawn: account %s is a %s account, not %s"
                     % (acct, entry.get("provider"),
                        ACCOUNT_PROVIDERS[h]), 9)
            if entry.get("loggedIn") is False:
                fail("spawn: account %s is not logged in" % acct, 9)
            charged = acct
        else:
            creds = st.get("agent_credentials")
            if creds is None:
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
        st.setdefault("live_sessions", []).append(spawned_session())
        save()
        fail("spawn rejected: no capacity", 7)
    if mode == "fail_clean":
        # post-exec non-zero exit with NO session ever registered — the
        # listing afterwards is provably empty, yet the outcome is
        # still ambiguous for the launcher (AC-M2': never undone on an
        # empty listing)
        fail("spawn rejected: model unavailable", 7)
    if mode == "bad_utf8":
        # post-exec ambiguous with undecodable output (M9K-F4): the
        # daemon registered the session, then the CLI emitted invalid
        # UTF-8 on both pipes and exited non-zero — decoding this
        # output must never raise after exec.
        st.setdefault("live_sessions", []).append(spawned_session())
        save()
        sys.stdout.buffer.write(bytes([0xff, 0xfe]) + b" spawned\\n")
        sys.stderr.buffer.write(b"spawn failed " + bytes([0xff]) + b"\\n")
        sys.exit(7)
    if mode == "sleep":
        time.sleep(float(st.get("sleep_seconds", 5)))
    if mode == "silent":
        sys.exit(0)
    if mode == "garbage":
        print("unrelated banner, no session identifier"); sys.exit(0)
    st.setdefault("live_sessions", []).append(spawned_session())
    save()
    if mode == "json":
        emit({"session": {"id": st["session_id"]},
              "promptBytes": 11, "systemPromptBytes": 23})
    # AO 0.15.6 prints `spawned session <id> "<name>" (<harness>)` +
    # optional ` (claimed <ref>)` and ` [prompt <n> B, system <m> B]`
    # suffixes — INFERRED, never documented. `stdout_session_id` lets a
    # test make stdout disagree with the real session row: the recorded
    # handle must come from `ao session ls`, never from this text.
    suffix = ""
    if opt("--claim-pr"):
        suffix += " (claimed %s)" % opt("--claim-pr")
    prompt = opt("--prompt", "")
    if prompt or st.get("system_prompt_bytes", 0):
        suffix += " [prompt %d B, system %d B]" % (
            len(prompt), st.get("system_prompt_bytes", 0))
    print('spawned session %s "%s" (%s)%s'
          % (st.get("stdout_session_id", st["session_id"]),
             opt("--name", "?"), opt("--harness", "?"), suffix))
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

# Harnesses with a documented `ao spawn --account` credential binding
# (AO 0.15.6 --help) -> the fake daemon's subscription account they
# map to.
_SPAWNABLE_HARNESS_ACCOUNTS = {"claude-code": "device-claude",
                               "codex": "device-codex"}

# The model make_ao_task's selector carries by default: _reserve_gated
# writes it into the attempt's durable dispatch.authorized record
# (D-135/M9K-F1) and spawn_worker passes it as `ao spawn --model`
# (AC-M1'). It is a model DECLARED free in the packaged default
# policy.toml — the gated reserve path clears the spend gate's
# fail-closed [models] check.
_TEST_MODEL = "swe-2-high"

# fake-daemon AO project id -> repository path, mirrored into
# projects.policy['ao_repo_path'] by _sync_ao_repos (fixture glue: a
# real deployment declares the same path the AO project was registered
# with). Cleared per test by the fake_ao fixture.
_AO_PROJECT_REPOS = {}


def _project_fixture(path, pid="p1"):
    """Mirror the real `ao project get scopepilot --json` shape observed
    on AO 0.15.6 (fixture state only — the runtime never calls
    `ao project get`)."""
    return {"id": pid, "name": pid, "kind": "single_repo",
            "path": str(path), "repo": "https://github.com/o/%s.git" % pid,
            "defaultBranch": "main", "agent": "claude-code",
            "config": {"containerReap": {}, "agentConfig": {},
                       "worker": {"agent": "devin", "agentConfig": {}},
                       "orchestrator": {"agent": "other-orch",
                                        "agentConfig": {"x": 1}},
                       "trackerIntake": {}, "customKey": {"keep": 1}}}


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


@pytest.fixture
def fake_ao(tmp_path, monkeypatch):
    _AO_PROJECT_REPOS.clear()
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
        # `ao agent ls` never exposes — billed only for harnesses
        # without --account support, which ScopePilot never reaches.
        "agent_credentials": {"devin": "dev-cred-9f3a"},
        "projects": {},
    }
    state_path.write_text(json.dumps(state))
    monkeypatch.setenv("AO_BIN", str(script))
    monkeypatch.setenv("AO_FAKE_STATE", str(state_path))
    return FakeAo(str(script), state_path, log)


def add_ao_project(fake, pid, path):
    """Register an AO project in the fake daemon AND remember its repo
    path so _sync_ao_repos can declare it ScopePilot-side."""
    st = fake.state()
    st["projects"][pid] = _project_fixture(path, pid)
    fake.save(st)
    _AO_PROJECT_REPOS[pid] = str(path)
    return st["projects"][pid]


def _sync_ao_repos(env):
    """Mirror the fake AO project registry into the ScopePilot-side
    declaration projects.policy['ao_repo_path'] — the runtime has no
    `ao project get`, so the repository AO uses must be declared."""
    for pid, path in _AO_PROJECT_REPOS.items():
        helpers.make_project(env, pid)
        env.conn.execute(
            "UPDATE projects SET policy=json_set(policy,"
            " '$.ao_repo_path', ?) WHERE project_id=?",
            (path, pid))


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


def live_session(sid, *, harness="claude-code", project="p1",
                 role="worker", branch="ao/foreign/root",
                 terminated=False):
    return {"id": sid, "projectId": project, "role": role,
            "status": "terminated" if terminated else "working",
            "activity": "active",
            "harness": harness, "branch": branch, "prs": [],
            "isTerminated": terminated,
            "provisionState": "ready"}


def make_account(env, account_id, *, harness="claude-code",
                 credential_ref=None, grants=(), capacity=1,
                 assurance="provider-verified", unsupported=False):
    """Enroll + verify an account. Only claude-code/codex carry a
    documented ``ao spawn --account`` credential binding; any OTHER
    harness is mapped onto the claude-code fixture account (COMPAT for
    sibling suites that still enroll harness='devin' — they exercise
    the spawn lifecycle, not the harness name). Pass unsupported=True
    to enroll verbatim for the F1 refusal tests."""
    if harness not in _SPAWNABLE_HARNESS_ACCOUNTS and not unsupported:
        harness, credential_ref = "claude-code", "device-claude"
    elif credential_ref is None and not unsupported:
        credential_ref = _SPAWNABLE_HARNESS_ACCOUNTS[harness]
    provider = {"claude-code": "anthropic", "codex": "openai"}.get(
        harness, "cognition")
    accounts.enroll(env.conn, account_id=account_id, provider=provider,
                    harness=harness, alias=account_id, owner="admin",
                    credential_ref=credential_ref, capacity=capacity,
                    now=env.clock.now())
    accounts.verify(env.conn, account_id, assurance=assurance,
                    verification_type="canary", now=env.clock.now())
    for pid, role, backend in grants:
        accounts.grant(env.conn, account_id, pid, role, backend)


def make_ao_task(env, task_id="t1", account="a1", *, backend="ao",
                 base_sha=None, model=_TEST_MODEL, project_id="p1"):
    """AO-bound task whose selector carries a model — the value the
    spend gate authorizes and _reserve_gated writes into the attempt's
    dispatch.authorized record (AC-M1'). model=None leaves the
    selector model-less — authorized only under the backend-default
    classification, the no-concrete-model refusal shape AC-M2'
    exercises (D-135/M9K-F1)."""
    selector = helpers.exact(account)
    if model is not None:
        selector = {**selector, "model": model}
    helpers.make_task(env, task_id, selector=selector, backend=backend,
                      base_sha=base_sha, project_id=project_id)


def insert_ao_attempt(env, attempt_id, *, task_id="t1", state="reserved",
                      account_id=None, base_sha=None, checkpoint_sha=None,
                      fence=None, backend="ao"):
    """Direct attempts row for cases that do NOT go through reserve() —
    refusal shapes, prior-live binding attempts, in-flight records.
    state='reserved' produces a REAL reservation shape (fence + bound
    account and worker slots + task 'reserved') — the only admission
    shape AC-1 allows; compat for sibling suites that drive the spawn
    lifecycle through this helper."""
    _sync_ao_repos(env)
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
        " VALUES (?, 'p1', ?, 1, 'worker', ?, ?, ?, ?, ?, ?, ?, ?)",
        (attempt_id, task_id, backend, account_id, state, base_sha,
         checkpoint_sha, fence, ts, ts))
    if state == "reserved" and account_id:
        env.conn.execute(
            "UPDATE account_slots SET attempt_id=? WHERE account_id=?"
            " AND ordinal=(SELECT min(ordinal) FROM account_slots"
            " WHERE account_id=? AND attempt_id IS NULL)",
            (attempt_id, account_id, account_id))
        env.conn.execute(
            "UPDATE worker_slots SET attempt_id=? WHERE ordinal=("
            " SELECT min(ordinal) FROM worker_slots"
            " WHERE attempt_id IS NULL)", (attempt_id,))
        env.conn.execute(
            "UPDATE tasks SET status='reserved' WHERE task_id=?"
            " AND task_revision=1", (task_id,))
    # Every attempt went through reserve() conceptually — record the
    # same attempt.reserved pin and, for the admission shape a gated
    # dispatch leaves, the dispatch.authorized record spawn_worker
    # binds --model from (D-135/M9K-F1: matched on task identity).
    sel = env.conn.execute(
        "SELECT account_selector FROM tasks WHERE task_id=?"
        " AND task_revision=1", (task_id,)).fetchone()
    sel_model = (json.loads(sel["account_selector"]).get("model")
                 if sel is not None else None)
    record_event(
        env.conn, "attempt.reserved", "coordinator",
        project_id="p1", attempt_id=attempt_id,
        payload=json.dumps(
            {"account_id": account_id, "fence": fence,
             "model": sel_model}),
        now=env.clock.now())
    record_event(
        env.conn, "dispatch.authorized", "coordinator",
        project_id="p1", attempt_id=attempt_id,
        payload=json.dumps(
            {"model": (sel_model if sel_model is not None
                       else scheduler.DEFAULT_DISPATCH_MODEL),
             "projected_usd": 0.0,
             "task_id": task_id, "task_revision": 1}),
        now=env.clock.now())


def reserve_attempt(env, task_id="t1"):
    """scheduler._reserve_gated -> a real 'reserved' attempt holding
    slots, fence, dispatch intent and the per-attempt
    'dispatch.authorized' record (D-135/M9K-F1): the gated path is the
    only reservation that arms an AO spawn — a plain reserve() leaves
    no authorization and never reaches exec."""
    _sync_ao_repos(env)
    task = env.conn.execute(
        "SELECT * FROM tasks WHERE task_id=?"
        " ORDER BY task_revision DESC LIMIT 1", (task_id,)).fetchone()
    policy = policy_mod.load_policy()
    model = json.loads(task["account_selector"]).get("model")
    if model is not None:
        # tests pin arbitrary model names; declare the pin free so the
        # real spend gate admits it
        policy.models.setdefault(model, {"paid": False})
    with tx(env.conn):
        att, reason, _model, _notify = scheduler._reserve_gated(
            env.conn, policy, task, scheduler._cap_bucket(task["role"]),
            env.clock.now(), None)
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


def _record_snapshot(env, attempt_id, branch, *, harness="claude-code",
                     before=()):
    """Persist the pre-spawn baseline spawn_worker records before
    `ao spawn` — for tests that build the crash/quarantine window
    without running spawn_worker itself."""
    record_event(env.conn, "ao.spawn_snapshot", "coordinator",
                 project_id="p1", attempt_id=attempt_id,
                 payload=json.dumps({"branch": branch,
                                     "harness": harness,
                                     "before_ids": list(before)}),
                 now=env.clock.now())


def _ao_env(env, fake_ao, tmp_path, *, with_repo=True):
    """AO project registered in the fake daemon, its repo declared in
    projects.policy['ao_repo_path'], and an enrolled claude-code
    account (a documented --account-capable harness)."""
    if with_repo:
        _, head, seed = helpers.make_repo(tmp_path)
        repo_path = seed
    else:
        head = None
        repo_path = tmp_path / "repo"
        repo_path.mkdir()
    add_ao_project(fake_ao, "p1", repo_path)
    _sync_ao_repos(env)
    make_account(env, "a1", grants=[("p1", "worker", "ao")])
    return head, repo_path


# ------------------------------------------- AC-2: invocation plumbing

def test_ac2_argv_list_and_session_ls(env, fake_ao):
    """AC-2: ao calls use argv lists; session ls parses the real
    {data, meta} envelope shape."""
    assert ao_agent._session_ls("p1") == []
    set_live_sessions(fake_ao, [live_session("s1")])
    assert ao_agent._session_ls("p1")[0]["id"] == "s1"
    assert fake_ao.calls() == [
        ["session", "ls", "--project", "p1", "--json"],
        ["session", "ls", "--project", "p1", "--json"]]


def test_ac2_session_kill_covered(env, fake_ao):
    """AC-2: `ao session kill` — the third allowed verb — terminates a
    session the fake then reports as terminated."""
    set_live_sessions(fake_ao, [live_session("sess-abc123")])
    ao_agent.run_ao(["session", "kill", "sess-abc123",
                     "--project", "p1"])
    rows = fake_ao.state()["live_sessions"]
    assert rows[0]["isTerminated"] is True
    with pytest.raises(ScopePilotError):
        ao_agent.run_ao(["session", "kill", "no-such", "--project",
                         "p1"])


def test_ac2_missing_binary_raises_scopepilot_error(env, fake_ao):
    """AC-2/F8: a nonexistent AO_BIN gives ScopePilotError, not OSError."""
    with pytest.raises(ScopePilotError):
        ao_agent.run_ao(["status"], ao_bin=str(
            Path(env.tmp_path) / "no-such-ao"))


def test_ac2_missing_binary_is_pre_exec(env, fake_ao):
    """AC-2/F1: a missing binary is pre_exec — provably no AO effects."""
    with pytest.raises(ScopePilotError) as ei:
        ao_agent.run_ao(["status"], ao_bin=str(
            Path(env.tmp_path) / "no-such-ao"))
    assert getattr(ei.value, "pre_exec", False) is True


def test_ac2_non_executable_raises_scopepilot_error(env, fake_ao):
    """AC-2/F8: a non-executable AO_BIN (PermissionError) is wrapped."""
    path = Path(env.tmp_path) / "not-exec"
    path.write_text("x")
    path.chmod(0o644)
    with pytest.raises(ScopePilotError):
        ao_agent.run_ao(["status"], ao_bin=str(path))


def test_ac2_non_executable_is_pre_exec(env, fake_ao):
    """AC-2/F1: a failed exec is provably not a launched AO command."""
    path = Path(env.tmp_path) / "not-exec"
    path.write_text("x")
    path.chmod(0o644)
    with pytest.raises(ScopePilotError) as ei:
        ao_agent.run_ao(["status"], ao_bin=str(path))
    assert getattr(ei.value, "pre_exec", False) is True


def test_ac2_nonzero_exit_raises(env, fake_ao):
    """AC-2: a failing ao gives a clear ScopePilotError."""
    with pytest.raises(ScopePilotError) as ei:
        ao_agent.run_ao(["bogus", "command"])
    assert "rc=2" in str(ei.value)


def test_ac2_nonzero_exit_is_post_exec(env, fake_ao):
    """AC-2/F1: a non-zero exit is post-exec — effects unknown, never
    proof that nothing happened."""
    with pytest.raises(ScopePilotError) as ei:
        ao_agent.run_ao(["bogus", "command"])
    assert getattr(ei.value, "post_exec", False) is True


def test_ac2_timeout_marks_ambiguous(env, fake_ao):
    """AC-2/F1: timeout errors carry ambiguous=True (spawn may exist)."""
    set_spawn_mode(fake_ao, "sleep", sleep_seconds=5)
    with pytest.raises(ScopePilotError) as ei:
        ao_agent.run_ao(["spawn"], timeout=0.3)
    assert getattr(ei.value, "ambiguous", False) is True


def test_ac2_invalid_json_raises(env, fake_ao):
    st = fake_ao.state()
    st["force_stdout"] = "not json at all"
    fake_ao.save(st)
    with pytest.raises(ScopePilotError):
        ao_agent.run_ao(["session", "ls", "--project", "p1", "--json"],
                        parse_json=True)


# --------------------------------------------- AC-2: spawn evidence

def test_ac2_session_id_bound_from_session_ls_not_stdout(
        env, fake_ao, tmp_path):
    """AC-2: stdout is NEVER parsed — the fake prints a DECOY id in its
    inferred `spawned session` line while the real session row carries
    sess-abc123. The recorded handle must be the session-ls id."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    st = fake_ao.state()
    st["stdout_session_id"] = "sess-decoy-999"
    fake_ao.save(st)
    out = ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert out["session_id"] == "sess-abc123"
    assert attempt(env, att_id)["external_handle"] == "sess-abc123"
    assert env.conn.execute(
        "SELECT COUNT(*) FROM attempts"
        " WHERE external_handle='sess-decoy-999'").fetchone()[0] == 0


def test_ac2_json_spawn_stdout_not_contract(env, fake_ao, tmp_path):
    """AC-2: even JSON-shaped stdout is undocumented — the session id
    still comes only from the session-ls row."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    set_spawn_mode(fake_ao, "json")
    out = ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert out["session_id"] == "sess-abc123"


@pytest.mark.parametrize("mode", ["silent", "garbage"])
def test_ac2_unknown_spawn_response_quarantines(env, fake_ao, tmp_path,
                                                mode):
    """AC-2/D-44: rc=0 whose session never surfaces in `ao session ls`
    is an UNKNOWN response — zero new matching rows — the attempt
    quarantines, holding the slots, with ao.spawn_ambiguous."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    set_spawn_mode(fake_ao, mode)
    with pytest.raises(ScopePilotError):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert att["external_handle"] is None
    assert free_slots(env, "a1") == 0  # slots retained until resolved
    assert env.conn.execute(
        "SELECT 1 FROM events WHERE kind='ao.spawn_ambiguous'"
        " AND attempt_id=?", (att_id,)).fetchone() is not None


def test_ac2_ambiguous_evidence_quarantines(env, fake_ao, tmp_path,
                                            monkeypatch):
    """AC-2/D-44: TWO NEW live sessions on the attempt's dedicated
    branch are ambiguous evidence — quarantine, holding the slots,
    with ``ao.spawn_ambiguous`` recorded instead of guessing an id."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    branch = f"scopepilot/{att_id}/{head[:12]}"
    calls = {"n": 0}

    def staged_ls(pid):
        calls["n"] += 1
        if calls["n"] == 1:
            return []  # pre-spawn snapshot: empty baseline
        return [live_session("sess-new-1", branch=branch),
                live_session("sess-new-2", branch=branch)]

    monkeypatch.setattr(ao_agent, "_session_ls", staged_ls)
    with pytest.raises(ScopePilotError):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert att["external_handle"] is None
    assert free_slots(env, "a1") == 0
    assert fake_ao.spawn_calls()  # the real spawn still ran
    assert env.conn.execute(
        "SELECT 1 FROM events WHERE kind='ao.spawn_ambiguous'"
        " AND attempt_id=?", (att_id,)).fetchone() is not None


def test_ac2_preexisting_matching_session_not_evidence(
        env, fake_ao, tmp_path):
    """AC-2/D-44: a session already on the dedicated branch BEFORE
    `ao spawn` is in the pre-spawn snapshot and never counts as
    evidence — the single NEW session this spawn created is the bound
    handle."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    set_live_sessions(fake_ao, [
        live_session("sess-squatter",
                     branch=f"scopepilot/{att_id}/{head[:12]}")])
    out = ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert out["session_id"] == "sess-abc123"  # the NEW row
    att = attempt(env, att_id)
    assert att["state"] == "running"
    assert att["external_handle"] == "sess-abc123"


def test_ac2_preexisting_only_zero_new_quarantines(
        env, fake_ao, tmp_path):
    """AC-2/D-44: a preexisting session on the dedicated branch does
    NOT rescue a spawn that produced zero new sessions — the outcome
    is ambiguous: quarantine, slots held, ao.spawn_ambiguous."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    set_live_sessions(fake_ao, [
        live_session("sess-squatter",
                     branch=f"scopepilot/{att_id}/{head[:12]}")])
    set_spawn_mode(fake_ao, "silent")  # rc 0, no session created
    with pytest.raises(ScopePilotError):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert att["external_handle"] is None
    assert free_slots(env, "a1") == 0
    assert env.conn.execute(
        "SELECT 1 FROM events WHERE kind='ao.spawn_ambiguous'"
        " AND attempt_id=?", (att_id,)).fetchone() is not None


def test_ac2_session_ls_failure_quarantines(env, fake_ao, tmp_path,
                                            monkeypatch):
    """AC-2/D-44: a spawn that exits 0 followed by a failing POST-spawn
    session-ls evidence check is ambiguous — quarantine, holding
    slots, with ao.spawn_ambiguous recorded. (A failing PRE-spawn
    snapshot provably launches nothing and only rolls the claim
    back.)"""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    real_ls = ao_agent._session_ls
    calls = {"n": 0}

    def staged_ls(pid):
        calls["n"] += 1
        if calls["n"] == 1:
            return real_ls(pid)  # pre-spawn snapshot succeeds
        raise ScopePilotError("daemon unreachable")

    monkeypatch.setattr(ao_agent, "_session_ls", staged_ls)
    with pytest.raises(ScopePilotError):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert free_slots(env, "a1") == 0
    assert env.conn.execute(
        "SELECT 1 FROM events WHERE kind='ao.spawn_ambiguous'"
        " AND attempt_id=?", (att_id,)).fetchone() is not None


def test_ac2_pre_spawn_snapshot_failure_restores_reservation(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-2/D-44: when the pre-spawn session snapshot itself fails the
    spawn never runs — provably nothing launched, so the claim is
    undone and the reservation restored."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)

    def failing_ls(pid):
        raise ScopePilotError("daemon unreachable")

    monkeypatch.setattr(ao_agent, "_session_ls", failing_ls)
    with pytest.raises(ScopePilotError):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "reserved"
    assert att["external_handle"] is None
    assert free_slots(env, "a1") == 0  # reservation slots kept
    assert not fake_ao.spawn_calls()   # spawn never ran


def test_ac2_nonzero_spawn_exit_quarantines(env, fake_ao, tmp_path):
    """AC-2/F1: a non-zero spawn exit is NOT evidence no session was
    created — the fake registers the session then exits non-zero and
    the attempt quarantines keeping its slots. The next detection tick
    then BINDS the live session as evidence and resolves the launch."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    set_spawn_mode(fake_ao, "fail")
    with pytest.raises(ScopePilotError):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert free_slots(env, "a1") == 0  # slots retained until resolved
    # evidence resolution (D-58): the tick warns — it never binds; the
    # operator's `ao resolve` binds the verified novel session
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["bound_sessions"] == []
    assert st["unaccounted_sessions"] == ["sess-abc123"]
    assert attempt(env, att_id)["external_handle"] is None
    ao_agent.resolve_attempt(env.conn, att_id, session_id="sess-abc123",
                             now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "running"
    assert att["external_handle"] == "sess-abc123"


def test_ac2_spawn_invalid_utf8_decoded_fail_safe(env, fake_ao):
    """AC-D1 (M9K-F4): undecodable AO output is decoded with
    errors="replace", never raises UnicodeDecodeError — the non-gated
    path classifies the non-zero exit post_exec like any other."""
    set_spawn_mode(fake_ao, "bad_utf8")
    with pytest.raises(ScopePilotError) as ei:
        ao_agent.run_ao(["spawn"])
    assert getattr(ei.value, "post_exec", False) is True
    assert "�" in str(ei.value)


def test_ac2_gated_spawn_invalid_utf8_decoded_fail_safe(env, fake_ao):
    """AC-D1 (M9K-F4): the gated spawn path spawn_worker uses decodes
    undecodable output with errors="replace" — no escaped
    UnicodeDecodeError past communicate()."""
    set_spawn_mode(fake_ao, "bad_utf8")
    pids = []
    with pytest.raises(ScopePilotError) as ei:
        ao_agent.run_ao(["spawn"], on_spawn=pids.append)
    assert pids  # the gated child identity was registered
    assert getattr(ei.value, "post_exec", False) is True


def test_ac2_spawn_invalid_utf8_quarantines(env, fake_ao, tmp_path):
    """AC-D2/D3 (M9K-F4): `ao spawn` emits undecodable bytes and exits
    non-zero AFTER the daemon registered the session — post-exec
    ambiguous → quarantine holding slots, ao.spawn_ambiguous recorded.
    A decode error escaping here would leave the attempt 'running'
    with a NULL handle instead."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    set_spawn_mode(fake_ao, "bad_utf8")
    with pytest.raises(ScopePilotError):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert att["external_handle"] is None
    assert free_slots(env, "a1") == 0  # slots retained until resolved
    assert fake_ao.spawn_calls()       # the gated spawn really ran
    assert env.conn.execute(
        "SELECT 1 FROM events WHERE kind='ao.spawn_ambiguous'"
        " AND attempt_id=?", (att_id,)).fetchone() is not None


def test_ac2_unexpected_spawn_error_quarantines(env, fake_ao, tmp_path,
                                                monkeypatch):
    """AC-D2 (M9K-F4): ANY unexpected exception out of the post-exec
    spawn path — not only ScopePilotError — follows the D-44
    ambiguous→quarantine path; nothing escapes leaving the attempt
    'running' with a NULL handle."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    real_run_ao = ao_agent.run_ao

    def exploding(args, **kw):
        if args and args[0] == "spawn":
            raise UnicodeDecodeError("utf-8", b"\xff", 0, 1,
                                     "invalid start byte")
        return real_run_ao(args, **kw)

    monkeypatch.setattr(ao_agent, "run_ao", exploding)
    with pytest.raises(UnicodeDecodeError):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert att["external_handle"] is None
    assert free_slots(env, "a1") == 0
    assert env.conn.execute(
        "SELECT 1 FROM events WHERE kind='ao.spawn_ambiguous'"
        " AND attempt_id=?", (att_id,)).fetchone() is not None


def test_ac2_bind_tx_failure_quarantines(env, fake_ao, tmp_path,
                                         monkeypatch):
    """AC-D2 (M9K-F4): an unexpected exception INSIDE the post-evidence
    handle-bind transaction — here a transient record_event failure on
    attempt.running AFTER the handle UPDATE — rolls the tx back and must
    follow the D-44 ambiguous→quarantine path instead of escaping and
    leaving the attempt 'running' with a NULL handle. The listing
    resolved (the daemon's session is live), so the spawn lock frees
    while the quarantined-NULL attempt holds its slots for `ao resolve`
    to bind."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    real_record = ao_agent.record_event

    def flaky_record(conn, kind, actor, **kw):
        if kind == "attempt.running":
            raise RuntimeError("injected transient event failure")
        return real_record(conn, kind, actor, **kw)

    monkeypatch.setattr(ao_agent, "record_event", flaky_record)
    with pytest.raises(RuntimeError):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert att["external_handle"] is None   # the bind rolled back
    assert free_slots(env, "a1") == 0       # slots held until resolved
    assert fake_ao.spawn_calls()            # the gated spawn really ran
    # the spawn lock row is gone — the listing resolved, so another
    # `ao spawn` into this project may proceed
    assert env.conn.execute(
        "SELECT 1 FROM ao_spawn_lock WHERE attempt_id=?",
        (att_id,)).fetchone() is None
    # the rolled-back record never landed; the ambiguity is recorded
    # with the session evidence the operator needs to resolve
    assert env.conn.execute(
        "SELECT 1 FROM events WHERE kind='attempt.running'"
        " AND attempt_id=?", (att_id,)).fetchone() is None
    ev = env.conn.execute(
        "SELECT payload FROM events WHERE kind='ao.spawn_ambiguous'"
        " AND attempt_id=?", (att_id,)).fetchone()
    assert ev is not None
    assert "sess-abc123" in ev["payload"]
    # the session the daemon registered is bindable evidence — the
    # operator's `ao resolve` ends the hold
    assert fake_ao.state()["live_sessions"][0]["id"] == "sess-abc123"
    ao_agent.resolve_attempt(env.conn, att_id, session_id="sess-abc123",
                             now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "running"
    assert att["external_handle"] == "sess-abc123"


def test_ac2_spawn_timeout_quarantines(env, fake_ao, tmp_path,
                                       monkeypatch):
    """AC-2/F1: an ambiguous (timeout) spawn error quarantines instead of
    releasing slots."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    real_run_ao = ao_agent.run_ao

    def timing_out(args, **kw):
        if args and args[0] == "spawn":
            err = ScopePilotError("ao command timed out after 120s")
            err.ambiguous = True
            raise err
        return real_run_ao(args, **kw)

    monkeypatch.setattr(ao_agent, "run_ao", timing_out)
    with pytest.raises(ScopePilotError):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert attempt(env, att_id)["state"] == "quarantined"
    assert free_slots(env, "a1") == 0


def test_acd4_communicate_error_kills_and_reaps_released_child(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-D4/D5 (M9K-F5): an unexpected communicate() failure on the
    RELEASED gated child — not the handled timeout/OSError shapes —
    kills and reaps the child with a bounded wait BEFORE the generic
    ambiguous->quarantine path runs. The fake `ao` child provably
    exec'd (its spawn call is logged), is dead afterwards, the attempt
    quarantines holding its slots, and a proven reap frees the
    spawn-lock row."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    set_spawn_mode(fake_ao, "sleep", sleep_seconds=30)
    gated = []
    real_popen = subprocess.Popen
    real_communicate = subprocess.Popen.communicate

    class RecordingPopen(real_popen):
        def __init__(self, *a, **kw):
            super().__init__(*a, **kw)
            if self.args[:2] == [sys.executable, "-c"]:
                gated.append(self)

        def communicate(self, *a, **kw):
            if self.args[:2] == [sys.executable, "-c"]:
                # the fake daemon logs argv at startup: a logged spawn
                # call proves the released gated child really exec'd
                # `ao` and is sleeping inside it
                deadline = time.monotonic() + 5
                while (not fake_ao.spawn_calls()
                       and time.monotonic() < deadline):
                    time.sleep(0.01)
                raise RuntimeError("injected communicate failure")
            return real_communicate(self, *a, **kw)

    monkeypatch.setattr(subprocess, "Popen", RecordingPopen)
    with pytest.raises(ScopePilotError) as ei:
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert getattr(ei.value, "ambiguous", False) is True
    assert gated and fake_ao.spawn_calls()  # real released `ao` child
    child = gated[0]
    assert child.returncode is not None      # reaped
    with pytest.raises(ProcessLookupError):
        os.kill(child.pid, 0)                # no live pid
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert att["external_handle"] is None
    assert free_slots(env, "a1") == 0
    # reap proven -> AC-D4 frees the spawn-lock row; the quarantined-
    # NULL release guard owns the slot hold
    assert env.conn.execute(
        "SELECT 1 FROM ao_spawn_lock WHERE attempt_id=?",
        (att_id,)).fetchone() is None


def test_acd4_unprovable_reap_retains_spawn_lock(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-D4/D5 (M9K-F5): when the reap of the released gated child
    cannot be proved (the bounded wait still reports it running), the
    spawn-lock row — carrying the durable child pid identity — is
    RETAINED and the attempt still quarantines: the error surfaces
    with retain_spawn_lock, never as an untracked live child."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    set_spawn_mode(fake_ao, "sleep", sleep_seconds=30)
    gated = []
    real_popen = subprocess.Popen
    real_wait = subprocess.Popen.wait
    real_communicate = subprocess.Popen.communicate

    class RefusingPopen(real_popen):
        def __init__(self, *a, **kw):
            super().__init__(*a, **kw)
            if self.args[:2] == [sys.executable, "-c"]:
                gated.append(self)

        def communicate(self, *a, **kw):
            if self.args[:2] == [sys.executable, "-c"]:
                raise RuntimeError("injected communicate failure")
            return real_communicate(self, *a, **kw)

        def wait(self, timeout=None):
            if self.args[:2] == [sys.executable, "-c"]:
                # reap unprovable: the bounded wait reports still-running
                raise subprocess.TimeoutExpired("gate-child", timeout)
            return real_wait(self, timeout=timeout)

    monkeypatch.setattr(subprocess, "Popen", RefusingPopen)
    try:
        with pytest.raises(ScopePilotError) as ei:
            ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
        assert getattr(ei.value, "ambiguous", False) is True
        assert getattr(ei.value, "retain_spawn_lock", False) is True
        att = attempt(env, att_id)
        assert att["state"] == "quarantined"
        assert att["external_handle"] is None
        assert free_slots(env, "a1") == 0
        lock = env.conn.execute(
            "SELECT spawn_pid FROM ao_spawn_lock WHERE attempt_id=?",
            (att_id,)).fetchone()
        assert lock is not None and lock["spawn_pid"] == gated[0].pid
    finally:
        # the patched wait left the really-SIGKILLed child unreaped —
        # reap it so no zombie survives the test
        for child in gated:
            if child.returncode is None:
                real_wait(child)


def test_ac2_preexec_spawn_failure_restores_reservation(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-2/F1: a pre-exec failure provably launched nothing — the claim
    is undone and the attempt returns to 'reserved' still holding its
    reservation slots (and the runner marker is cleared so a retry CAS
    can succeed)."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    real_run_ao = ao_agent.run_ao

    def refusing(args, **kw):
        if args and args[0] == "spawn":
            err = ScopePilotError("ao command failed to start")
            err.pre_exec = True
            raise err
        return real_run_ao(args, **kw)

    monkeypatch.setattr(ao_agent, "run_ao", refusing)
    with pytest.raises(ScopePilotError):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "reserved"
    assert att["external_handle"] is None
    assert free_slots(env, "a1") == 0  # reservation slots kept
    intent = env.conn.execute(
        "SELECT status FROM dispatch_intents WHERE attempt_id=?",
        (att_id,)).fetchone()
    assert intent["status"] == "abandoned"
    # retry succeeds: the runner marker was restored, CAS still works
    monkeypatch.setattr(ao_agent, "run_ao", real_run_ao)
    out = ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert out["session_id"] == "sess-abc123"


def test_ac2_mid_spawn_crash_is_reconciled(env, fake_ao, tmp_path):
    """AC-2/F1: a running AO attempt whose handle was never recorded is
    picked up by scheduler.reconcile and quarantined — the detection
    tick then warns about the live session and `ao resolve` binds it
    back as evidence."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    # a fake-runner state file exists with an unrelated handle
    env.runner.start({"attempt_id": "unrelated", "packet_digest": "d"})
    ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    # simulate the crash window: session launched but handle unrecorded
    env.conn.execute(
        "UPDATE attempts SET external_handle=NULL WHERE attempt_id=?",
        (att_id,))
    report = scheduler.reconcile(env.conn, {"fake": env.runner},
                                 now=env.clock.now())
    assert report["quarantined"] == [att_id]
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert free_slots(env, "a1") == 0
    # the live session on the dedicated branch warns on the tick
    # (D-58: never binds); the operator's `ao resolve` binds it back
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["bound_sessions"] == []
    assert st["unaccounted_sessions"] == ["sess-abc123"]
    ao_agent.resolve_attempt(env.conn, att_id, session_id="sess-abc123",
                             now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "running"
    assert att["external_handle"] == "sess-abc123"


def test_ac2_stopped_attempt_during_spawn_not_resurrected(
        env, fake_ao, tmp_path, monkeypatch):
    """AC-2/F1: if the attempt is stopped/revoked between the claim and
    the session-id write, the CAS refuses to resurrect it and the live
    AO session id is recorded in an event, not lost."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    real_ls = ao_agent._session_ls

    def stopping_ls(pid):
        rows = real_ls(pid)
        env.conn.execute(
            "UPDATE attempts SET state='stopped' WHERE attempt_id=?",
            (att_id,))
        return rows

    monkeypatch.setattr(ao_agent, "_session_ls", stopping_ls)
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert "sess-abc123" in str(ei.value)
    att = attempt(env, att_id)
    assert att["state"] == "stopped"  # never resurrected
    ev = env.conn.execute(
        "SELECT payload FROM events WHERE kind='ao.session_orphaned'"
    ).fetchone()
    assert ev is not None
    assert json.loads(ev["payload"])["session_id"] == "sess-abc123"


# ------------------------------------------- AC-1: spawn admission

def test_ac1_spawn_argv_and_session_recorded(env, fake_ao, tmp_path):
    """AC-1: a reserved attempt -> ao spawn with project/kind/harness/
    branch/name/prompt/account; session id recorded; slots kept; intent
    launched; the packet carries the attempt's own fence."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    fence = attempt(env, att_id)["fence"]
    out = ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert out["attempt_id"] == att_id
    assert out["session_id"] == "sess-abc123"
    assert out["state"] == "running"
    spawn = fake_ao.spawn_calls()[0]
    assert spawn[:3] == ["spawn", "--project", "p1"]
    assert "--kind" in spawn and spawn[spawn.index("--kind") + 1] == "worker"
    assert spawn[spawn.index("--harness") + 1] == "claude-code"
    assert spawn[spawn.index("--account") + 1] == "device-claude"
    assert spawn[spawn.index("--branch") + 1] == \
        f"scopepilot/{att_id}/{head[:12]}"
    assert spawn[spawn.index("--base") + 1] == f"scopepilot/{att_id}-base"
    prompt = spawn[spawn.index("--prompt") + 1]
    assert f'"attempt_id": "{att_id}"' in prompt
    assert f'"fence": {fence}' in prompt
    att = attempt(env, att_id)
    assert att["state"] == "running"
    assert att["external_handle"] == "sess-abc123"
    assert att["runner"] == "ao"
    assert free_slots(env, "a1") == 0
    intent = env.conn.execute(
        "SELECT status FROM dispatch_intents WHERE attempt_id=?",
        (att_id,)).fetchone()
    assert intent["status"] == "launched"
    # only the allowed runtime verbs were invoked
    verbs = {c[0] for c in fake_ao.calls()}
    assert verbs == {"spawn", "session"}


def test_ac1_queued_attempt_refused(env, fake_ao, tmp_path):
    """AC-1: a queued attempt is refused — only a reservation (slots,
    fence, bound account) may be launched."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="a1", state="queued",
                      base_sha=head, fence=5)
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert "reserved" in str(ei.value)
    assert not fake_ao.spawn_calls()
    assert attempt(env, "att1")["state"] == "queued"


@pytest.mark.parametrize("state", ["running", "stopped", "submitted",
                                   "quarantined"])
def test_ac1_non_reserved_states_refused(env, fake_ao, tmp_path, state):
    """AC-1: every non-reserved state is refused before any AO call."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att1", account_id="a1", state=state,
                      base_sha=head, fence=5)
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, "att1", now=env.clock.now())
    assert not fake_ao.spawn_calls()


def test_ac1_stale_fence_refused(env, fake_ao, tmp_path):
    """AC-1: a reserved attempt whose fence is no longer the task's
    active_fence is refused — a superseded attempt must never launch."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    env.conn.execute(
        "INSERT INTO fences (created_at) VALUES (?)",
        (str(env.clock.now()),))
    new_fence = env.conn.execute(
        "SELECT max(fence) FROM fences").fetchone()[0]
    env.conn.execute(
        "UPDATE tasks SET active_fence=? WHERE task_id='t1'",
        (new_fence,))
    with pytest.raises(FenceError):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert not fake_ao.spawn_calls()
    assert attempt(env, att_id)["state"] == "reserved"


def test_ac1_reserved_non_ao_backend_refused(env, fake_ao, tmp_path):
    """AC-1: a reserved attempt on another backend is refused — the
    operator hands it off and reserves the successor instead of
    spawn-worker mutating another backend's reservation."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", backend="fake", base_sha=head)
    accounts.grant(env.conn, "a1", "p1", "worker", "fake")
    att_id = reserve_attempt(env)
    assert attempt(env, att_id)["backend"] == "fake"
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert "backend" in str(ei.value)
    assert not fake_ao.spawn_calls()
    assert attempt(env, att_id)["state"] == "reserved"


def test_ac1_reserved_claimed_atomically(env, fake_ao, tmp_path):
    """AC-1/F1: a reserved AO attempt keeps its existing slots through a
    single-transaction claim (no release/re-attach window)."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    assert attempt(env, att_id)["state"] == "reserved"
    out = ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert out["attempt_id"] == att_id  # no successor churn
    att = attempt(env, att_id)
    assert att["state"] == "running"
    assert att["external_handle"] == "sess-abc123"
    assert free_slots(env, "a1") == 0


def test_ac1_claim_failure_keeps_reservation(env, fake_ao, tmp_path):
    """AC-1/F1/F10: if eligibility fails, the reserved attempt keeps its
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


def test_ac1_reserved_account_rebind_rejected(env, fake_ao, tmp_path):
    """AC-1: the spawn binds the RESERVED account — an explicit
    --account naming another ScopePilot account is refused."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_account(env, "a2", harness="codex",
                 grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, att_id, account_id="a2",
                              now=env.clock.now())
    assert attempt(env, att_id)["state"] == "reserved"
    assert not fake_ao.spawn_calls()


def test_ac1_concurrent_claim_does_not_overwrite(env, fake_ao, tmp_path,
                                               monkeypatch):
    """AC-1/F1: if a competing caller claims the attempt between our
    read and our CAS marker, we fail with Conflict and never overwrite
    the dispatch intent or runner of a now-running attempt."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    real_mat = ao_agent._materialize_base

    def racing_materialize(*a, **kw):
        # a competing caller wins the claim while we prepare the base
        env.conn.execute(
            "UPDATE attempts SET state='running', runner='other',"
            " external_handle='sess-race' WHERE attempt_id=?",
            (att_id,))
        return real_mat(*a, **kw)

    monkeypatch.setattr(ao_agent, "_materialize_base",
                        racing_materialize)
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "running"
    assert att["runner"] == "other"
    assert att["external_handle"] == "sess-race"
    assert not fake_ao.spawn_calls()


def test_ac1_disabled_before_claim_cannot_launch(env, fake_ao, tmp_path,
                                                 monkeypatch):
    """AC-1/F10: an account disabled after the eligibility pre-check but
    before the slot claim is caught by the post-claim recheck — the
    claim is rolled back, no spawn ever runs."""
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


def test_ac1_fence_bumped_before_claim_cannot_launch(env, fake_ao,
                                                    tmp_path, monkeypatch):
    """AC-1: a handoff/stop bumping the task fence between the pre-check
    and the claim is caught inside the claim transaction — the claim
    rolls back, no spawn."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    real_mat = ao_agent._materialize_base

    def fencing_materialize(*a, **kw):
        env.conn.execute(
            "INSERT INTO fences (created_at) VALUES (?)",
            (str(env.clock.now()),))
        env.conn.execute(
            "UPDATE tasks SET active_fence=(SELECT max(fence) FROM"
            " fences) WHERE task_id='t1'")
        return real_mat(*a, **kw)

    monkeypatch.setattr(ao_agent, "_materialize_base",
                        fencing_materialize)
    with pytest.raises(FenceError):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert attempt(env, att_id)["state"] == "reserved"
    assert not fake_ao.spawn_calls()


def test_ac1_base_ref_materialized_in_ao_repo(env, fake_ao, tmp_path):
    """AC-1/F4: --base points at a verified ref created in the declared
    AO project repository (policy.ao_repo_path), not merely the
    ScopePilot sot."""
    head, seed = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert gitops.rev_parse_or_none(
        seed, f"scopepilot/{att_id}-base") == head
    spawn = fake_ao.spawn_calls()[0]
    assert spawn[spawn.index("--base") + 1] == f"scopepilot/{att_id}-base"


def test_ac1_undeclared_ao_repo_path_fails_closed(env, fake_ao, tmp_path):
    """AC-1/F4: the allowed runtime command set has no project lookup —
    the AO repository must be declared ScopePilot-side
    (projects.policy['ao_repo_path']); undeclared fails closed before
    any claim or AO call."""
    _, head, seed = helpers.make_repo(tmp_path)
    make_account(env, "a1", grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert "ao_repo_path" in str(ei.value)
    assert attempt(env, att_id)["state"] == "reserved"
    assert free_slots(env, "a1") == 0
    assert not fake_ao.calls()


def test_ac1_base_missing_in_ao_repo_fails_closed(env, fake_ao, tmp_path):
    """AC-1/F4/F11: when the declared AO repo lacks the attempt base the
    spawn fails before the claim — no silent default-branch fallback;
    the reservation stays intact."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    missing = "0" * 40
    make_ao_task(env, "t1", "a1", base_sha=missing)
    att_id = reserve_attempt(env)
    env.conn.execute(
        "UPDATE attempts SET base_sha=? WHERE attempt_id=?",
        (missing, att_id))
    with pytest.raises(ScopePilotError):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "reserved"
    assert free_slots(env, "a1") == 0
    assert not fake_ao.spawn_calls()


def test_ac1_no_approved_base_fails_closed(env, fake_ao, tmp_path):
    """AC-1/F4: an attempt with no approved base SHA and no checkpoint is
    never spawned — AO would silently start it on the project default
    branch. No launch, reservation intact."""
    _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=None)
    att_id = reserve_attempt(env)
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "reserved"
    assert free_slots(env, "a1") == 0
    assert not fake_ao.spawn_calls()


def test_ac1_base_provenance_mismatch_fails(env, fake_ao, tmp_path):
    """AC-1/F4: a recorded attempt base that disagrees with the task
    contract's approved base is not ours to trust — refuse before any
    launch or claim."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    env.conn.execute(
        "UPDATE attempts SET base_sha=? WHERE attempt_id=?",
        ("f" * 40, att_id))
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert "does not match" in str(ei.value)
    att = attempt(env, att_id)
    assert att["state"] == "reserved"
    assert free_slots(env, "a1") == 0
    assert not fake_ao.spawn_calls()


def test_ac1_materialize_error_leaves_attempt_untouched(
        env, fake_ao, tmp_path):
    """AC-1/F11: a base-preparation failure happens before the claim, so
    the attempt stays reserved with its slots held."""
    add_ao_project(fake_ao, "p1", tmp_path / "nonexistent-repo")
    _sync_ao_repos(env)
    make_account(env, "a1", grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "a1", base_sha="a" * 40)
    att_id = reserve_attempt(env)
    with pytest.raises(ScopePilotError):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "reserved"
    assert att["external_handle"] is None
    assert free_slots(env, "a1") == 0


def test_ac1_eligibility_blocks_disabled_account(env, fake_ao, tmp_path):
    """AC-1/F10: the reserved account is eligibility-checked — a
    disabled account with a retained grant cannot launch."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    accounts.set_enabled(env.conn, "a1", False, now=env.clock.now())
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert "disabled" in str(ei.value)
    assert not fake_ao.spawn_calls()


def test_ac1_eligibility_blocks_drained_account(env, fake_ao, tmp_path):
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    accounts.drain(env.conn, "a1", now=env.clock.now())
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert not fake_ao.spawn_calls()


# ------------------------- AC-M1'/M2'/M3': bound --model (D-43/F7)


def test_acm1_spawn_argv_carries_bound_model(env, fake_ao, tmp_path):
    """AC-M1': `ao spawn` argv carries ``--model`` with the exact model
    the dispatch.authorized record bound — passed verbatim, exactly
    once."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head, model="gpt-6.1-terra")
    att_id = reserve_attempt(env)
    out = ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert out["state"] == "running"
    spawn = fake_ao.spawn_calls()[0]
    assert spawn.count("--model") == 1
    assert spawn[spawn.index("--model") + 1] == "gpt-6.1-terra"


def test_acm1_selector_changed_after_reserve_keeps_bound_model(
        env, fake_ao, tmp_path):
    """AC-M1'/AC-M3': the launched model is bound at dispatch — a
    post-reserve edit of the task's account_selector (a different
    model, even a different account) cannot substitute it: argv still
    carries the authorized value from the dispatch.authorized record,
    proving the selector is never re-read at launch."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head, model="bound-model-7")
    att_id = reserve_attempt(env)
    env.conn.execute(
        "UPDATE tasks SET account_selector=? WHERE task_id='t1'"
        " AND task_revision=1",
        (json.dumps({"mode": "exact", "id": "a2",
                     "model": "different-model"}),))
    ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    spawn = fake_ao.spawn_calls()[0]
    assert spawn[spawn.index("--model") + 1] == "bound-model-7"
    pkt = json.loads(
        spawn[spawn.index("--prompt") + 1].rsplit("\n", 1)[-1])
    assert pkt["model"] == "bound-model-7"


def test_acm2_missing_packet_model_refused_pre_exec(
        env, fake_ao, tmp_path):
    """AC-M2'/D-135: the dispatch authorized NO concrete model — the
    selector named none, so dispatch.authorized records the
    backend-default classification, which is no model ``--model`` can
    pass. The spawn is refused through _undo_claim BEFORE the session
    snapshot and before `ao spawn` ever runs: the attempt returns to
    'reserved' holding its slots, the intent is abandoned, the spawn
    lock frees, and no model-less spawn or AO-default fallback
    happens."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head, model=None)
    att_id = reserve_attempt(env)
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert "model" in str(ei.value)
    att = attempt(env, att_id)
    assert att["state"] == "reserved"
    assert att["runner"] is None        # CAS marker restored for retry
    assert att["external_handle"] is None
    assert free_slots(env, "a1") == 0   # slots still held
    assert not fake_ao.spawn_calls()
    assert not fake_ao.calls()          # refused before ANY ao call
    intent = env.conn.execute(
        "SELECT status FROM dispatch_intents WHERE attempt_id=?",
        (att_id,)).fetchone()
    assert intent["status"] == "abandoned"
    assert env.conn.execute(
        "SELECT 1 FROM ao_spawn_lock WHERE attempt_id=?",
        (att_id,)).fetchone() is None
    assert env.conn.execute(
        "SELECT payload FROM events WHERE kind='attempt.launch_failed'"
        " AND attempt_id=?", (att_id,)).fetchone() is not None
    # the pin is durable — a retry fails the same way (the fix is a
    # new reservation, not a selector edit or a spawn retry)
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert attempt(env, att_id)["state"] == "reserved"
    assert not fake_ao.calls()


def test_acm2_ungated_reservation_refused_pre_exec(
        env, fake_ao, tmp_path):
    """AC-M2'/D-135: a reservation that never passed _reserve_gated
    carries NO dispatch.authorized record — spawn_worker refuses
    through _undo_claim before `ao spawn` ever runs, and `ao` is never
    exec'd at all: the attempt stays 'reserved' holding its slots."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    task = helpers.task_row(env, "t1")
    with tx(env.conn):
        att, reason = scheduler.reserve(env.conn, task,
                                        now=env.clock.now())
    assert att is not None, reason
    att_id = att["attempt_id"]
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert "model" in str(ei.value)
    att = attempt(env, att_id)
    assert att["state"] == "reserved"
    assert att["external_handle"] is None
    assert free_slots(env, "a1") == 0
    assert not fake_ao.calls()          # ao never exec'd
    assert env.conn.execute(
        "SELECT 1 FROM ao_spawn_lock WHERE attempt_id=?",
        (att_id,)).fetchone() is None


@pytest.mark.parametrize("payload", [
    {"model": _TEST_MODEL, "projected_usd": 0.0,
     "task_id": "t2", "task_revision": 1},
    {"model": _TEST_MODEL, "projected_usd": 0.0,
     "task_id": "t1", "task_revision": 99},
])
def test_acm2_authorization_bound_to_other_task_refused(
        env, fake_ao, tmp_path, payload):
    """AC-M1'/D-135: a dispatch.authorized record bound to a different
    task_id or task_revision never arms this attempt — the spawn
    refuses through _undo_claim before exec exactly like a missing
    record."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    env.conn.execute(
        "UPDATE events SET payload=? WHERE kind='dispatch.authorized'"
        " AND attempt_id=?", (json.dumps(payload), att_id))
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert "model" in str(ei.value)
    att = attempt(env, att_id)
    assert att["state"] == "reserved"
    assert att["external_handle"] is None
    assert free_slots(env, "a1") == 0
    assert not fake_ao.calls()
    assert env.conn.execute(
        "SELECT 1 FROM ao_spawn_lock WHERE attempt_id=?",
        (att_id,)).fetchone() is None


def test_acm2_authorization_without_model_refused(
        env, fake_ao, tmp_path):
    """AC-M2'/D-135: a dispatch.authorized record for this task that
    carries no model refuses through _undo_claim before exec — the
    event's presence alone never arms a spawn."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    env.conn.execute(
        "UPDATE events SET payload=? WHERE kind='dispatch.authorized'"
        " AND attempt_id=?",
        (json.dumps({"projected_usd": 0.0, "task_id": "t1",
                     "task_revision": 1}), att_id))
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert "model" in str(ei.value)
    assert attempt(env, att_id)["state"] == "reserved"
    assert free_slots(env, "a1") == 0
    assert not fake_ao.calls()


def test_acm2_postexec_failure_quarantines(env, fake_ao, tmp_path):
    """AC-M2'/D-44: `ao spawn` ran (argv carried the bound --model) and
    exited non-zero after the daemon registered a session — the
    outcome is ambiguous: the attempt quarantines HOLDING its slots;
    never undone."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    set_spawn_mode(fake_ao, "fail")
    with pytest.raises(ScopePilotError):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert free_slots(env, "a1") == 0
    spawn = fake_ao.spawn_calls()[0]
    assert spawn[spawn.index("--model") + 1] == _TEST_MODEL


def test_acm2_postexec_empty_listing_never_undone(
        env, fake_ao, tmp_path):
    """AC-M2': a post-exec failure is NEVER undone because the listing
    is empty — the daemon provably registered no session, yet the
    non-zero exit is ambiguous (the session may exist and simply not
    list): the attempt quarantines holding its slots rather than
    returning to 'reserved'."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    set_spawn_mode(fake_ao, "fail_clean")
    with pytest.raises(ScopePilotError):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert free_slots(env, "a1") == 0
    assert not fake_ao.state().get("live_sessions")


def test_acm3_spawn_worker_cli_records_bound_model_argv(
        env, fake_ao, tmp_path):
    """AC-M3': end to end through the real CLI — `scopepilot ao
    spawn-worker` on a gated reserved attempt records `ao spawn` argv
    at the fake daemon whose --model is the dispatch-authorized value,
    and the packet embedded in --prompt carries packet["model"]."""
    from scopepilot import cli
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head, model="e2e-model-3")
    att_id = reserve_attempt(env)
    assert cli.main(["--data-dir", env.data_dir,
                     "ao", "spawn-worker", att_id]) == 0
    spawn = fake_ao.spawn_calls()[0]
    assert spawn[spawn.index("--model") + 1] == "e2e-model-3"
    pkt = json.loads(
        spawn[spawn.index("--prompt") + 1].rsplit("\n", 1)[-1])
    assert pkt["model"] == "e2e-model-3"
    assert attempt(env, att_id)["state"] == "running"


# -------------------------------------- AC-1: credential binding (F1)

@pytest.mark.parametrize("harness", ["devin", "droid", "agy", "aider"])
def test_ac1_unsupported_harness_refused_before_spawn(
        env, fake_ao, tmp_path, harness):
    """AC-1/F1: `ao spawn --account` is documented for Claude Code and
    Codex subscription accounts ONLY — every other harness is refused
    before ANY ao call; a declared ao:<harness> claim can never
    demonstrate what credential the daemon would charge."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_account(env, "d1", harness=harness,
                 credential_ref=f"ao:{harness}",
                 grants=[("p1", "worker", "ao")], unsupported=True)
    make_ao_task(env, "t1", "d1", base_sha=head)
    att_id = reserve_attempt(env)
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert "credential" in str(ei.value)
    assert not fake_ao.calls()  # refused before ANY ao call
    assert attempt(env, att_id)["state"] == "reserved"
    assert free_slots(env, "d1") == 0


def test_ac1_harness_must_match_enrolled(env, fake_ao, tmp_path):
    """AC-1: --harness may only CONFIRM the enrolled harness — a
    different harness name is a different credential surface."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, att_id, harness="codex",
                              now=env.clock.now())
    assert "harness" in str(ei.value)
    assert not fake_ao.spawn_calls()


def test_ac1_claude_code_account_bound_via_credential_ref(
        env, fake_ao, tmp_path):
    """AC-1/F1: the reserved account's declared AO reference
    (credential_ref) is passed as the documented --account flag — the
    charged account is the launched account."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    out = ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert out["harness"] == "claude-code"
    spawn = fake_ao.spawn_calls()[0]
    assert spawn[spawn.index("--account") + 1] == "device-claude"
    assert out["ao_account"] == "device-claude"


def test_ac1_codex_account_bound_via_credential_ref(
        env, fake_ao, tmp_path):
    """AC-1/F1: codex is the second documented --account-capable
    harness — bound to its declared subscription account."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_account(env, "cx1", harness="codex",
                 credential_ref="device-codex",
                 grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "cx1", base_sha=head)
    att_id = reserve_attempt(env)
    out = ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    spawn = fake_ao.spawn_calls()[0]
    assert spawn[spawn.index("--account") + 1] == "device-codex"
    assert out["ao_account"] == "device-codex"


def test_ac1_absent_ao_reference_refused(env, fake_ao, tmp_path):
    """AC-1/F1: a --account-capable harness with NO declared AO
    reference refuses before spawn — no silent default."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_account(env, "cc1", harness="claude-code",
                 credential_ref=None, grants=[("p1", "worker", "ao")],
                 unsupported=True)
    make_ao_task(env, "t1", "cc1", base_sha=head)
    att_id = reserve_attempt(env)
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert "credential_ref" in str(ei.value)
    assert not fake_ao.calls()
    assert attempt(env, att_id)["state"] == "reserved"


def test_ac1_path_like_credential_ref_is_no_ao_reference(
        env, fake_ao, tmp_path):
    """AC-1/F1: a path-like credential_ref is a file credential, not a
    declared AO account id — refused; an explicit --ao-account cannot
    substitute for the declaration."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_account(env, "cc1", harness="claude-code",
                 credential_ref="/path/to/cred-file",
                 grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "cc1", base_sha=head)
    att_id = reserve_attempt(env)
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    with pytest.raises(Conflict):
        ao_agent.spawn_worker(env.conn, att_id,
                              ao_account="device-claude",
                              now=env.clock.now())
    assert not fake_ao.spawn_calls()


def test_ac1_explicit_ao_account_alone_cannot_bind(
        env, fake_ao, tmp_path):
    """AC-1/F1: an explicit --ao-account WITHOUT an enrolled
    credential_ref is refused — daemon membership does not prove the
    ScopePilot account is associated with that credential."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_account(env, "cc1", harness="claude-code",
                 credential_ref=None, grants=[("p1", "worker", "ao")],
                 unsupported=True)
    make_ao_task(env, "t1", "cc1", base_sha=head)
    att_id = reserve_attempt(env)
    for ao_acct in ("bogus-account", "device-claude"):
        with pytest.raises(Conflict) as ei:
            ao_agent.spawn_worker(env.conn, att_id,
                                  ao_account=ao_acct,
                                  now=env.clock.now())
        assert "credential_ref" in str(ei.value)
    assert not fake_ao.spawn_calls()


def test_ac1_ao_account_mismatch_rejected(env, fake_ao, tmp_path):
    """AC-1/F1: an explicit --ao-account that disagrees with the
    reserved account's declared reference is rejected."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, att_id,
                              ao_account="device-codex",
                              now=env.clock.now())
    assert "does not match" in str(ei.value)
    assert not fake_ao.spawn_calls()


def test_ac1_ao_account_flag_confirms_enrolled_id(env, fake_ao,
                                                  tmp_path):
    """AC-1/F1: --ao-account may CONFIRM the declared credential but can
    never pick a different or undeclared one."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    out = ao_agent.spawn_worker(env.conn, att_id,
                                ao_account="device-claude",
                                now=env.clock.now())
    assert out["ao_account"] == "device-claude"
    spawn = fake_ao.spawn_calls()[0]
    assert spawn[spawn.index("--account") + 1] == "device-claude"


def test_ac1_provider_mismatch_caught_daemon_side(env, fake_ao,
                                                  tmp_path):
    """AC-1/F1: a declared reference naming another provider's AO
    account (codex account on a claude-code spawn) passes our argv —
    the daemon itself rejects it; the post-exec failure is ambiguous,
    so the attempt quarantines holding slots."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_account(env, "cc1", harness="claude-code",
                 credential_ref="device-codex",
                 grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "cc1", base_sha=head)
    att_id = reserve_attempt(env)
    with pytest.raises(ScopePilotError):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert free_slots(env, "cc1") == 0
    spawn = fake_ao.spawn_calls()[0]
    assert spawn[spawn.index("--account") + 1] == "device-codex"


def test_ac1_logged_out_account_caught_daemon_side(env, fake_ao,
                                                   tmp_path):
    """AC-1/F1: a declared AO account that is not logged in on the host
    is rejected by the daemon — post-exec ambiguous → quarantine."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    set_ao_accounts(fake_ao, [
        {"id": "device-claude", "provider": "claude", "device": True,
         "kind": "subscription", "default": True,
         "signedIn": False, "loggedIn": False}])
    with pytest.raises(ScopePilotError):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert attempt(env, att_id)["state"] == "quarantined"
    assert free_slots(env, "a1") == 0


def test_ac1_binding_is_exclusive_across_accounts(env, fake_ao,
                                                  tmp_path):
    """AC-1/F1: two enabled accounts claiming the same AO credential
    would charge separate slots to one actual credential — the launch
    is refused until the other claim is released. An account without an
    ao grant cannot compete for the binding."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_account(env, "a3")  # no grants -> cannot run ao
    make_account(env, "a2",
                 grants=[("p1", "worker", "ao")])  # same credential
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert "a2" in str(ei.value)
    assert not fake_ao.spawn_calls()
    # disabling the competing claimant releases the binding
    accounts.set_enabled(env.conn, "a2", False, now=env.clock.now())
    out = ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert out["account_id"] == "a1"
    assert out["harness"] == "claude-code"


def test_ac1_binding_whitespace_equivalent_rejected(env, fake_ao,
                                                    tmp_path):
    """AC-1/C2-2: a competitor declaring the same AO credential with
    padding whitespace (' device-claude ') is the SAME claim — the
    normalized exclusivity check must refuse the launch."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_account(env, "a2", credential_ref=" device-claude ",
                 grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert "a2" in str(ei.value)
    assert not fake_ao.spawn_calls()


@pytest.mark.parametrize("live_state", ["reserved", "running",
                                        "quarantined"])
def test_ac1_binding_retained_while_prior_attempt_live(
        env, fake_ao, tmp_path, live_state):
    """AC-1/C2-3: disabling the competing claimant does NOT release its
    credential claim while a live AO attempt may still consume it —
    only after the attempt resolves may the binding pass."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_account(env, "a2", grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att-live", account_id="a2",
                      state=live_state, base_sha=head, fence=6)
    # M6H's latest-revision invariant (D-135/M9K-TESTFIX): att-live
    # parks on r1 — for live_state='reserved' its task claim flips r1
    # to 'reserved' — while the fixture reserve claims r2, the only
    # revision reserve() is allowed to touch
    env.conn.execute(
        "INSERT INTO tasks (task_id,task_revision,project_id,"
        "goal_revision,milestone_revision,outcome_id,role,backend,"
        "base_sha,allowed_paths,mandatory_checks,dependencies,"
        "criterion_ids,account_selector,status,created_at)"
        " SELECT task_id,2,project_id,goal_revision,milestone_revision,"
        "outcome_id,role,backend,base_sha,allowed_paths,"
        "mandatory_checks,dependencies,criterion_ids,account_selector,"
        "'eligible',created_at FROM tasks"
        " WHERE task_id='t1' AND task_revision=1")
    accounts.set_enabled(env.conn, "a2", False, now=env.clock.now())
    att_id = reserve_attempt(env)
    with pytest.raises(Conflict) as ei:
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert "a2" in str(ei.value)
    assert not fake_ao.spawn_calls()
    # once the live attempt resolves the claim is released
    env.conn.execute(
        "UPDATE attempts SET state='stopped' WHERE attempt_id='att-live'")
    out = ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert out["account_id"] == "a1"


def test_ac1_binding_released_after_terminal_attempt(env, fake_ao,
                                                     tmp_path):
    """AC-1/C2-3: a disabled competitor whose AO attempt is already in a
    terminal state does NOT retain the claim — its session provably
    ended."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_account(env, "a2", grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att-dead", account_id="a2", state="stopped",
                      base_sha=head, fence=6)
    accounts.set_enabled(env.conn, "a2", False, now=env.clock.now())
    att_id = reserve_attempt(env)
    out = ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert out["account_id"] == "a1"


# ------------------------------------------------- D-38 (F1/C2-A1)

def _spawn_packet(fake):
    spawn = fake.spawn_calls()[-1]
    return json.loads(
        spawn[spawn.index("--prompt") + 1].rsplit("\n", 1)[-1])


def test_d38_claude_code_charge_equals_enrolled_identity(
        env, fake_ao, tmp_path):
    """AC-1/D-38/F1: the credential the daemon bills for the spawn is
    provably the identity bound to the selected ScopePilot account —
    asserted on the fake daemon's argv (--account) and its account
    store."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    out = ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    charge = fake_ao.state()["spawn_charges"][-1]
    assert charge["account"] == "device-claude"
    assert charge["credential"] == "device-claude"
    assert charge["harness"] == "claude-code"
    assert charge["packet_account"] == "a1"
    spawn = fake_ao.spawn_calls()[0]
    assert spawn[spawn.index("--account") + 1] == "device-claude"
    pkt = _spawn_packet(fake_ao)
    assert pkt["ao_account"] == "device-claude"
    assert pkt["credential_binding"] == "device-claude"
    assert pkt["account_id"] == "a1"
    assert out["ao_account"] == "device-claude"


def test_d38_binding_mismatch_refused_daemon_side(env, fake_ao):
    """AC-1/D-38/F1: a spawn whose packet declares a binding that does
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
    """AC-1/D-38: the daemon refuses to bill an --account id absent from
    its account store."""
    with pytest.raises(ScopePilotError) as ei:
        ao_agent.run_ao(
            ["spawn", "--project", "p1", "--kind", "worker",
             "--harness", "claude-code", "--branch", "b", "--name",
             "n", "--prompt", "x", "--account", "ghost-acct"])
    assert getattr(ei.value, "post_exec", False) is True
    assert not fake_ao.state().get("spawn_charges")


def test_d38_declared_account_missing_daemon_side_quarantines(
        env, fake_ao, tmp_path):
    """AC-2/D-38 (boundary): the declared AO reference is passed
    verbatim; when the daemon's account store lacks it the spawn fails
    post-exec — ambiguous — so the attempt quarantines keeping slots."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    set_ao_accounts(fake_ao, [])  # daemon store knows no accounts
    with pytest.raises(ScopePilotError):
        ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert free_slots(env, "a1") == 0
    assert not fake_ao.state().get("spawn_charges")


# ------------------------------------------------- AC-4: ao sessions

def test_ac4_sessions_lists_recorded_sessions(env, fake_ao, tmp_path):
    """AC-4: `ao sessions` (ao_agent.status) lists the AO sessions
    recorded for the project's ScopePilot attempts, cross-checked live
    against read-only `ao session ls` — a recorded session missing
    from the listing is reported not live."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["project_id"] == "p1"
    assert st["sessions"] == [{
        "attempt_id": att_id, "session_id": "sess-abc123",
        "state": "running", "account_id": "a1", "live": True,
        "harness": "claude-code",
        "branch": f"scopepilot/{att_id}/{head[:12]}"}]
    assert st["unaccounted_sessions"] == []
    assert st["bound_sessions"] == []
    # once the session is gone from the daemon listing it reports dead
    set_live_sessions(fake_ao, [])
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["sessions"][0]["live"] is False
    # every recorded ao call is within the allowed runtime command set
    allowed = {("spawn",), ("session", "ls"), ("session", "kill")}
    for c in fake_ao.calls():
        head_args = tuple(c[:2]) if c[:1] == ["session"] else tuple(c[:1])
        assert head_args in allowed


def test_ac4_unaccounted_session_warns_once_only(env, fake_ao, tmp_path):
    """AC-4: a live session ScopePilot did not launch is a WARNING only
    — exactly one ao.owner_alert event per distinct session id, NO
    shadow attempt and NO slot hold; repeated ticks never re-alert."""
    helpers.make_project(env, "p1")
    make_account(env, "a1", grants=[("p1", "worker", "ao")])
    set_live_sessions(fake_ao, [live_session("sess-rogue")])
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["unaccounted_sessions"] == ["sess-rogue"]
    assert env.conn.execute(
        "SELECT COUNT(*) FROM attempts WHERE attempt_id LIKE"
        " 'ao-foreign-%'").fetchone()[0] == 0
    assert free_slots(env, "a1") == 1
    kinds = [r["kind"] for r in env.conn.execute(
        "SELECT kind FROM events WHERE kind LIKE 'ao.%'")]
    assert kinds == ["ao.owner_alert"]
    ev = env.conn.execute(
        "SELECT payload FROM events WHERE kind='ao.owner_alert'"
    ).fetchone()
    assert json.loads(ev["payload"])["session_id"] == "sess-rogue"
    # repeats: still unaccounted, still exactly ONE alert event
    for _ in range(2):
        st = ao_agent.status(env.conn, "p1", now=env.clock.now())
        assert st["unaccounted_sessions"] == ["sess-rogue"]
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='ao.owner_alert'"
    ).fetchone()[0] == 1
    assert free_slots(env, "a1") == 1


def test_ac4_spoofed_scopepilot_branch_still_warns(env, fake_ao,
                                                 tmp_path):
    """AC-4: a session on a scopepilot/<known-attempt> branch whose id
    was never recorded STILL warns — the branch name alone never
    suppresses the alert unless the named attempt is in flight."""
    helpers.make_project(env, "p1")
    make_account(env, "a1", grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "a1")
    # a KNOWN attempt — running with a different recorded handle — plus
    # a stopped one; neither is in flight.
    insert_ao_attempt(env, "att1", account_id="a1", state="running",
                      fence=5)
    env.conn.execute(
        "UPDATE attempts SET external_handle='sess-ours'"
        " WHERE attempt_id='att1'")
    set_live_sessions(fake_ao, [
        live_session("sess-spoof",
                     branch="scopepilot/att1/deadbeef1234")])
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["unaccounted_sessions"] == ["sess-spoof"]
    assert attempt(env, "att1")["external_handle"] == "sess-ours"
    ev = env.conn.execute(
        "SELECT payload FROM events WHERE kind='ao.owner_alert'"
    ).fetchone()
    assert json.loads(ev["payload"])["session_id"] == "sess-spoof"
    # the warning is deduplicated across ticks
    ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='ao.owner_alert'"
    ).fetchone()[0] == 1


def test_ac4_running_attempt_without_lock_warns(
        env, fake_ao, tmp_path):
    """Without a spawn lock, a novel session warns even within the window."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    branch = f"scopepilot/{att_id}/{head[:12]}"
    env.conn.execute(  # claimed but handle never recorded (spawn window)
        "UPDATE attempts SET state='running', runner='ao',"
        " external_handle=NULL WHERE attempt_id=?", (att_id,))
    _record_snapshot(env, att_id, branch)  # empty baseline: all novel
    set_live_sessions(fake_ao, [
        live_session("sess-abc123", branch=branch)])
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["bound_sessions"] == []
    assert st["unaccounted_sessions"] == ["sess-abc123"]
    att = attempt(env, att_id)
    assert att["state"] == "running"
    assert att["external_handle"] is None
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='ao.owner_alert'"
    ).fetchone()[0] == 1
    # Quarantine keeps the warning deduplicated until the operator resolves it.
    env.conn.execute(
        "UPDATE attempts SET state='quarantined' WHERE attempt_id=?",
        (att_id,))
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["bound_sessions"] == []
    assert st["unaccounted_sessions"] == ["sess-abc123"]
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='ao.owner_alert'"
    ).fetchone()[0] == 1
    assert attempt(env, att_id)["external_handle"] is None
    ao_agent.resolve_attempt(env.conn, att_id, session_id="sess-abc123",
                             now=env.clock.now())
    att = attempt(env, att_id)
    assert att["external_handle"] == "sess-abc123"


def test_ac4_stale_spawn_window_warns(env, fake_ao, tmp_path):
    """AC-4/F13: a session matching a 'running' attempt's snapshot
    whose spawn-resolve window LAPSED — the spawn provably ended
    without a disposition (crash) — warns like any unaccounted
    session instead of being silently pending."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    branch = f"scopepilot/{att_id}/{head[:12]}"
    env.conn.execute(
        "UPDATE attempts SET state='running', runner='ao',"
        " external_handle=NULL WHERE attempt_id=?", (att_id,))
    _record_snapshot(env, att_id, branch)
    set_live_sessions(fake_ao, [
        live_session("sess-abc123", branch=branch)])
    env.clock.advance(3600)  # far past the 120 s spawn bound
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["bound_sessions"] == []
    assert st["unaccounted_sessions"] == ["sess-abc123"]
    ev = env.conn.execute(
        "SELECT payload FROM events WHERE kind='ao.owner_alert'"
    ).fetchone()
    assert json.loads(ev["payload"])["session_id"] == "sess-abc123"


def test_ac4_quarantined_attempt_resolves_on_current_fence(
        env, fake_ao, tmp_path):
    """AC-4/D-58: a quarantined attempt (ambiguous spawn) whose fence
    is still current resolves to running via `ao resolve --session`
    when a NOVEL live session surfaces on its dedicated branch — the
    tick only warns about it."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    branch = f"scopepilot/{att_id}/{head[:12]}"
    env.conn.execute(
        "UPDATE attempts SET state='quarantined', runner='ao',"
        " external_handle=NULL WHERE attempt_id=?", (att_id,))
    _record_snapshot(env, att_id, branch)
    set_live_sessions(fake_ao, [
        live_session("sess-abc123", branch=branch)])
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["bound_sessions"] == []
    assert st["unaccounted_sessions"] == ["sess-abc123"]
    ao_agent.resolve_attempt(env.conn, att_id, session_id="sess-abc123",
                             now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "running"
    assert att["external_handle"] == "sess-abc123"


def test_ac4_quarantined_stale_fence_keeps_quarantine(env, fake_ao,
                                                    tmp_path):
    """AC-4/D-58 + fence: a quarantined attempt whose fence was
    revoked (stop/handoff) records the session id as evidence via
    `ao resolve` but is NEVER resolved back to running — a superseded
    attempt keeps its quarantine; the tick only warns."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    env.conn.execute(
        "UPDATE attempts SET state='quarantined', runner='ao',"
        " external_handle=NULL WHERE attempt_id=?", (att_id,))
    env.conn.execute(  # revoke the fence (what stop/handoff does)
        "INSERT INTO fences (created_at) VALUES (?)",
        (str(env.clock.now()),))
    env.conn.execute(
        "UPDATE tasks SET active_fence=(SELECT max(fence) FROM fences)"
        " WHERE task_id='t1'")
    _record_snapshot(env, att_id,
                     f"scopepilot/{att_id}/{head[:12]}")
    set_live_sessions(fake_ao, [
        live_session("sess-abc123",
                     branch=f"scopepilot/{att_id}/{head[:12]}")])
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["bound_sessions"] == []
    assert st["unaccounted_sessions"] == ["sess-abc123"]
    ao_agent.resolve_attempt(env.conn, att_id, session_id="sess-abc123",
                             now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"          # fence preserved
    assert att["external_handle"] == "sess-abc123"  # evidence recorded
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='ao.owner_alert'"
    ).fetchone()[0] == 1  # the tick warned — it never bound


def test_ac4_base_ref_session_is_not_evidence(env, fake_ao, tmp_path):
    """AC-4: a session on the scopepilot/<attempt>-base provenance ref
    is not launch evidence — the worker branch is
    scopepilot/<attempt>/<sha12> — so it warns once."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    env.conn.execute(
        "UPDATE attempts SET state='running', runner='ao',"
        " external_handle=NULL WHERE attempt_id=?", (att_id,))
    set_live_sessions(fake_ao, [
        live_session("sess-base", branch=f"scopepilot/{att_id}-base")])
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["bound_sessions"] == []
    assert st["unaccounted_sessions"] == ["sess-base"]
    assert attempt(env, att_id)["external_handle"] is None


def test_ac4_harness_mismatch_is_not_evidence(env, fake_ao, tmp_path):
    """AC-4: a session on the in-flight attempt's branch running a
    DIFFERENT harness than the bound account enrolled is not evidence —
    it warns once instead of being bound."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    env.conn.execute(
        "UPDATE attempts SET state='running', runner='ao',"
        " external_handle=NULL WHERE attempt_id=?", (att_id,))
    set_live_sessions(fake_ao, [
        live_session("sess-rogue", harness="droid",
                     branch=f"scopepilot/{att_id}/{head[:12]}")])
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["bound_sessions"] == []
    assert st["unaccounted_sessions"] == ["sess-rogue"]
    assert attempt(env, att_id)["external_handle"] is None


def test_ac4_known_and_terminated_skipped_orchestrator_warns(
        env, fake_ao, tmp_path):
    """AC-4/D-44: a recorded handle on a LIVE attempt and a terminated
    session are skipped silently, but an UNKNOWN orchestrator-role
    session is never launch evidence — it warns once like any other
    unknown live session."""
    helpers.make_project(env, "p1")
    make_account(env, "a1", grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "a1")
    insert_ao_attempt(env, "att1", account_id="a1", state="running",
                      fence=5)
    env.conn.execute(
        "UPDATE attempts SET external_handle='sess-ours'"
        " WHERE attempt_id='att1'")
    set_live_sessions(fake_ao, [
        live_session("sess-ours"),            # recorded on live attempt
        live_session("sess-term", terminated=True),
        live_session("sess-orch", role="orchestrator"),
    ])
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["unaccounted_sessions"] == ["sess-orch"]
    assert st["sessions"] == [{
        "attempt_id": "att1", "session_id": "sess-ours",
        "state": "running", "account_id": "a1", "live": True,
        "harness": "claude-code", "branch": "ao/foreign/root"}]
    ev = env.conn.execute(
        "SELECT payload FROM events WHERE kind='ao.owner_alert'"
    ).fetchone()
    assert json.loads(ev["payload"])["session_id"] == "sess-orch"
    # the warning is deduplicated across ticks
    ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='ao.owner_alert'"
    ).fetchone()[0] == 1


def test_ac4_orchestrator_on_inflight_branch_warns_not_binds(
        env, fake_ao, tmp_path):
    """AC-4/D-44: an orchestrator-role session is never launch evidence
    even on an in-flight attempt's dedicated branch — it is an unknown
    session and warns once, and no handle is bound."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    env.conn.execute(
        "UPDATE attempts SET state='running', runner='ao',"
        " external_handle=NULL WHERE attempt_id=?", (att_id,))
    set_live_sessions(fake_ao, [
        live_session("sess-orch", role="orchestrator",
                     branch=f"scopepilot/{att_id}/{head[:12]}")])
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["bound_sessions"] == []
    assert st["unaccounted_sessions"] == ["sess-orch"]
    assert attempt(env, att_id)["external_handle"] is None
    ev = env.conn.execute(
        "SELECT payload FROM events WHERE kind='ao.owner_alert'"
    ).fetchone()
    assert json.loads(ev["payload"])["session_id"] == "sess-orch"


def test_ac4_terminal_attempt_recorded_session_warns(
        env, fake_ao, tmp_path):
    """AC-4/D-44: only a recorded id on a LIVE attempt is quiet — a
    session id recorded on a STOPPED attempt that still lists live is
    a leaked session and warns once."""
    helpers.make_project(env, "p1")
    make_account(env, "a1", grants=[("p1", "worker", "ao")])
    make_ao_task(env, "t1", "a1")
    insert_ao_attempt(env, "att1", account_id="a1", state="running",
                      fence=5)
    env.conn.execute(
        "UPDATE attempts SET external_handle='sess-leaked',"
        " state='stopped' WHERE attempt_id='att1'")
    set_live_sessions(fake_ao, [live_session("sess-leaked")])
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["unaccounted_sessions"] == ["sess-leaked"]
    # the recorded session is still reported against its attempt
    assert st["sessions"][0]["session_id"] == "sess-leaked"
    assert st["sessions"][0]["live"] is True
    ev = env.conn.execute(
        "SELECT payload FROM events WHERE kind='ao.owner_alert'"
    ).fetchone()
    assert json.loads(ev["payload"])["session_id"] == "sess-leaked"
    ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='ao.owner_alert'"
    ).fetchone()[0] == 1


def test_ac4_warning_never_blocks_reservations(env, fake_ao, tmp_path):
    """AC-4: warning-only means NO capacity is held — a live rogue
    session must not block a legitimate reservation."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    set_live_sessions(fake_ao, [live_session("sess-rogue")])
    ao_agent.status(env.conn, "p1", now=env.clock.now())
    task = helpers.task_row(env, "t1")
    with tx(env.conn):
        att, reason = scheduler.reserve(env.conn, task,
                                        now=env.clock.now())
    assert att is not None, reason
    assert free_slots(env, "a1") == 0  # the reservation's own slot


def test_ac4_session_gone_is_silent(env, fake_ao, tmp_path):
    """AC-4: a warned session that later disappears needs no resolution
    machinery — no shadow record ever existed."""
    helpers.make_project(env, "p1")
    make_account(env, "a1", grants=[("p1", "worker", "ao")])
    set_live_sessions(fake_ao, [live_session("sess-rogue")])
    ao_agent.status(env.conn, "p1", now=env.clock.now())
    set_live_sessions(fake_ao, [])
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["unaccounted_sessions"] == []
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='ao.owner_alert'"
    ).fetchone()[0] == 1  # still exactly the one historical alert


# ------------------------------------- D-44: recorded-session stop

def _spawned_attempt(env, fake_ao, tmp_path):
    """A real spawned AO attempt: state 'running' with sess-abc123
    recorded as external_handle."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert attempt(env, att_id)["external_handle"] == "sess-abc123"
    return att_id


def test_d44_stop_kills_confirms_releases(env, fake_ao, tmp_path):
    """D-44: stopping a recorded-session attempt invokes the documented
    `ao session kill <id>`, confirms the session absent via the
    read-only `ao session ls`, and only then releases the slots."""
    att_id = _spawned_attempt(env, fake_ao, tmp_path)
    ao_agent.stop_session(env.conn, att_id, now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "stopped"
    assert free_slots(env, "a1") == 1
    assert not env.conn.execute(
        "SELECT 1 FROM worker_slots WHERE attempt_id=?",
        (att_id,)).fetchone()
    kills = [c for c in fake_ao.calls() if c[:2] == ["session", "kill"]]
    assert kills == [["session", "kill", "sess-abc123",
                      "--project", "p1"]]
    row = fake_ao.state()["live_sessions"][0]
    assert row["isTerminated"] is True
    # the fence was revoked while it was still ours
    assert helpers.task_row(env, "t1")["active_fence"] != att["fence"]
    assert env.conn.execute(
        "SELECT 1 FROM events WHERE kind='ao.session_dead'"
        " AND attempt_id=?", (att_id,)).fetchone() is not None


def test_d44_stop_kill_failure_quarantines_retains(
        env, fake_ao, tmp_path, monkeypatch):
    """D-44: `ao session kill` erroring while the session stays listed
    leaves the stop unresolved — quarantine retaining slots, no
    release."""
    att_id = _spawned_attempt(env, fake_ao, tmp_path)
    real_run_ao = ao_agent.run_ao

    def failing_kill(args, **kw):
        if args[:2] == ["session", "kill"]:
            raise ScopePilotError("kill transport failed")
        return real_run_ao(args, **kw)

    monkeypatch.setattr(ao_agent, "run_ao", failing_kill)
    with pytest.raises(Conflict):
        ao_agent.stop_session(env.conn, att_id, now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert att["external_handle"] == "sess-abc123"
    assert free_slots(env, "a1") == 0  # slots retained until resolved
    assert env.conn.execute(
        "SELECT 1 FROM events WHERE kind='ao.session_kill_unresolved'"
        " AND attempt_id=?", (att_id,)).fetchone() is not None


def test_d44_stop_session_still_listed_quarantines(
        env, fake_ao, tmp_path, monkeypatch):
    """D-44: kill exits 0 but the confirmation listing still shows the
    session live — the stop is unresolved: quarantine, slots
    retained."""
    att_id = _spawned_attempt(env, fake_ao, tmp_path)
    real_run_ao = ao_agent.run_ao

    def zombie_kill(args, **kw):
        if args[:2] == ["session", "kill"]:
            return ""  # rc 0, but the daemon never terminates it
        return real_run_ao(args, **kw)

    monkeypatch.setattr(ao_agent, "run_ao", zombie_kill)
    with pytest.raises(Conflict):
        ao_agent.stop_session(env.conn, att_id, now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert att["external_handle"] == "sess-abc123"
    assert free_slots(env, "a1") == 0
    assert env.conn.execute(
        "SELECT 1 FROM events WHERE kind='ao.session_kill_unresolved'"
        " AND attempt_id=?", (att_id,)).fetchone() is not None


def test_d44_stop_kill_error_quarantines_even_when_absent(
        env, fake_ao, tmp_path):
    """D-44 literal: `ao session kill` FAILING is unresolved even when
    the listing shows the session gone — the listing is confirmation
    for a successful kill, never a substitute for one. The stop
    refuses: quarantine retaining slots, no release."""
    att_id = _spawned_attempt(env, fake_ao, tmp_path)
    set_live_sessions(fake_ao, [])  # session row gone entirely
    with pytest.raises(Conflict):
        ao_agent.stop_session(env.conn, att_id, now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert free_slots(env, "a1") == 0
    assert env.conn.execute(
        "SELECT 1 FROM events WHERE kind='ao.session_kill_unresolved'"
        " AND attempt_id=?", (att_id,)).fetchone() is not None


def test_d44_quarantined_retry_releases_after_confirmed_kill(
        env, fake_ao, tmp_path):
    """D-44: the strict kill contract does not deadlock — a quarantined
    attempt whose session was already terminated (still listed) stops
    cleanly on retry: the idempotent kill exits 0, the listing
    confirms, slots release."""
    att_id = _spawned_attempt(env, fake_ao, tmp_path)
    env.conn.execute(
        "UPDATE attempts SET state='quarantined' WHERE attempt_id=?",
        (att_id,))
    set_live_sessions(fake_ao, [
        live_session("sess-abc123", branch="x")])
    st = fake_ao.state()
    st["live_sessions"][0]["isTerminated"] = True
    fake_ao.save(st)
    ao_agent.stop_session(env.conn, att_id, now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "stopped"
    assert free_slots(env, "a1") == 1


def test_d44_quarantined_attempt_recovers_via_stop(
        env, fake_ao, tmp_path):
    """D-44: a quarantined attempt whose recorded session is confirmed
    dead resolves to stopped and releases its slots — the quarantine
    hold ends when evidence resolves the fate."""
    att_id = _spawned_attempt(env, fake_ao, tmp_path)
    env.conn.execute(
        "UPDATE attempts SET state='quarantined' WHERE attempt_id=?",
        (att_id,))
    ao_agent.stop_session(env.conn, att_id, now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "stopped"
    assert free_slots(env, "a1") == 1


def test_d44_cli_attempt_stop_routes_through_kill(
        env, fake_ao, tmp_path):
    """D-44: `scopepilot attempt stop` on a recorded-session AO attempt
    goes through kill+confirm — the recorded fake argv contains the
    `ao session kill` call before the release."""
    from scopepilot import cli
    att_id = _spawned_attempt(env, fake_ao, tmp_path)
    assert cli.main(["--data-dir", env.data_dir,
                     "attempt", "stop", "--id", att_id]) == 0
    att = attempt(env, att_id)
    assert att["state"] == "stopped"
    assert free_slots(env, "a1") == 1
    assert any(c[:2] == ["session", "kill"]
               for c in fake_ao.calls())


def test_d44_cli_attempt_stop_kill_failure_refused(
        env, fake_ao, tmp_path, monkeypatch):
    """D-44: `attempt stop` is REFUSED when the recorded session cannot
    be confirmed dead — the CLI reports the error and the attempt
    quarantines retaining its slots instead of being released."""
    att_id = _spawned_attempt(env, fake_ao, tmp_path)
    real_run_ao = ao_agent.run_ao

    def zombie_kill(args, **kw):
        if args[:2] == ["session", "kill"]:
            return ""  # rc 0, but the session stays listed
        return real_run_ao(args, **kw)

    monkeypatch.setattr(ao_agent, "run_ao", zombie_kill)
    from scopepilot import cli
    assert cli.main(["--data-dir", env.data_dir,
                     "attempt", "stop", "--id", att_id]) == 2
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert free_slots(env, "a1") == 0


def test_d44_cli_handoff_kills_before_releasing(
        env, fake_ao, tmp_path):
    """D-44: `attempt handoff` on a recorded-session AO attempt invokes
    `ao session kill` + confirmation BEFORE handoff.handoff may
    release the source's slots to the successor path."""
    from scopepilot import cli
    att_id = _spawned_attempt(env, fake_ao, tmp_path)
    assert cli.main(["--data-dir", env.data_dir, "attempt", "handoff",
                     "--id", att_id, "--backend", "fake",
                     "--reason", "reroute"]) == 0
    att = attempt(env, att_id)
    assert att["state"] == "stopped"
    kills = [c for c in fake_ao.calls() if c[:2] == ["session", "kill"]]
    assert kills == [["session", "kill", "sess-abc123",
                      "--project", "p1"]]


def test_d44_cli_handoff_refused_when_session_survives(
        env, fake_ao, tmp_path, monkeypatch):
    """D-44: `attempt handoff` is refused while the recorded session
    cannot be confirmed dead — no successor, source quarantined with
    its slots held."""
    att_id = _spawned_attempt(env, fake_ao, tmp_path)
    real_run_ao = ao_agent.run_ao

    def zombie_kill(args, **kw):
        if args[:2] == ["session", "kill"]:
            return ""  # rc 0, but the session stays listed
        return real_run_ao(args, **kw)

    monkeypatch.setattr(ao_agent, "run_ao", zombie_kill)
    from scopepilot import cli
    assert cli.main(["--data-dir", env.data_dir, "attempt", "handoff",
                     "--id", att_id, "--backend", "fake",
                     "--reason", "reroute"]) == 2
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert free_slots(env, "a1") == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='attempt.handoff'"
    ).fetchone()[0] == 0


# -------------------------------- D-44 tick novelty + release kills
def test_d44_tick_stale_session_does_not_unquarantine(
        env, fake_ao, tmp_path):
    """D-44: a session already live in the persisted pre-spawn snapshot
    (the squatter whose existence caused a zero-new quarantine) is NOT
    launch evidence — the detection tick leaves the attempt quarantined
    and warns about the foreign session."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    branch = f"scopepilot/{att_id}/{head[:12]}"
    env.conn.execute(
        "UPDATE attempts SET state='quarantined', runner='ao',"
        " external_handle=NULL WHERE attempt_id=?", (att_id,))
    _record_snapshot(env, att_id, branch, before=["sess-squat"])
    set_live_sessions(fake_ao, [
        live_session("sess-squat", branch=branch)])
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["bound_sessions"] == []
    assert st["unaccounted_sessions"] == ["sess-squat"]
    assert attempt(env, att_id)["state"] == "quarantined"


def test_d44_tick_multiple_novel_matches_keep_quarantine(
        env, fake_ao, tmp_path):
    """D-44: two NOVEL sessions on the attempt's branch are the same
    ambiguous outcome spawn_worker quarantines — neither binds, both
    warn, the attempt keeps its slots."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    branch = f"scopepilot/{att_id}/{head[:12]}"
    env.conn.execute(
        "UPDATE attempts SET state='quarantined', runner='ao',"
        " external_handle=NULL WHERE attempt_id=?", (att_id,))
    _record_snapshot(env, att_id, branch)
    set_live_sessions(fake_ao, [
        live_session("sess-n1", branch=branch),
        live_session("sess-n2", branch=branch)])
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["bound_sessions"] == []
    assert st["unaccounted_sessions"] == ["sess-n1", "sess-n2"]
    assert attempt(env, att_id)["state"] == "quarantined"


def test_d44_tick_no_snapshot_binds_nothing(env, fake_ao, tmp_path):
    """D-44: an in-flight attempt with no persisted spawn snapshot
    provably never spawned — a session on its branch warns only."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    branch = f"scopepilot/{att_id}/{head[:12]}"
    env.conn.execute(
        "UPDATE attempts SET state='quarantined', runner='ao',"
        " external_handle=NULL WHERE attempt_id=?", (att_id,))
    set_live_sessions(fake_ao, [
        live_session("sess-x", branch=branch)])
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["bound_sessions"] == []
    assert st["unaccounted_sessions"] == ["sess-x"]
    assert attempt(env, att_id)["state"] == "quarantined"


def test_d44_spawn_worker_records_snapshot(env, fake_ao, tmp_path):
    """D-44: spawn_worker persists the pre-spawn baseline event the
    tick's novelty rule replays (branch, harness, before_ids)."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    row = env.conn.execute(
        "SELECT payload FROM events WHERE kind='ao.spawn_snapshot'"
        " AND attempt_id=?", (att_id,)).fetchone()
    assert row is not None
    snap = json.loads(row["payload"])
    assert snap["branch"] == f"scopepilot/{att_id}/{head[:12]}"
    assert snap["harness"] == "claude-code"
    assert snap["before_ids"] == []


def test_d44_cli_revoke_kills_recorded_session(env, fake_ao, tmp_path):
    """D-44: `account revoke` runs kill+confirm on the recorded AO
    session before accounts.revoke may release the attempt's slots."""
    from scopepilot import cli
    att_id = _spawned_attempt(env, fake_ao, tmp_path)
    assert cli.main(["--data-dir", env.data_dir,
                     "account", "revoke", "--id", "a1"]) == 0
    assert attempt(env, att_id)["state"] == "stopped"
    assert free_slots(env, "a1") == 1
    kills = [c for c in fake_ao.calls() if c[:2] == ["session", "kill"]]
    assert kills == [["session", "kill", "sess-abc123",
                      "--project", "p1"]]


def test_d44_cli_revoke_kills_novel_then_quarantines(
        env, fake_ao, tmp_path):
    """F7/D-58: revoke on a NULL-handle attempt with a persisted spawn
    snapshot is REFUSED — the attempt quarantines retaining its slots
    and the account stays active. Operator resolution replaces
    guessing: no novel-session kill is attempted (a live session the
    spawn may have created stays the operator's `ao resolve`
    evidence), and a retry hits the same refusal."""
    from scopepilot import cli
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    branch = f"scopepilot/{att_id}/{head[:12]}"
    env.conn.execute(
        "UPDATE attempts SET state='running', runner='ao',"
        " external_handle=NULL WHERE attempt_id=?", (att_id,))
    _record_snapshot(env, att_id, branch)
    set_live_sessions(fake_ao, [
        live_session("sess-orphan", branch=branch)])
    assert cli.main(["--data-dir", env.data_dir,
                     "account", "revoke", "--id", "a1"]) == 2
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert free_slots(env, "a1") == 0
    kills = [c for c in fake_ao.calls() if c[:2] == ["session", "kill"]]
    assert kills == []  # D-58: no kill-scan — operator resolves
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='ao.session_dead'"
        " AND attempt_id=?", (att_id,)).fetchone()[0] == 0
    assert env.conn.execute(
        "SELECT lifecycle FROM accounts WHERE account_id='a1'"
    ).fetchone()[0] == "active"
    # the quarantine waits on evidence — a retry hits the same
    # unresolved-outcome refusal
    assert cli.main(["--data-dir", env.data_dir,
                     "account", "revoke", "--id", "a1"]) == 2
    assert attempt(env, att_id)["state"] == "quarantined"


def test_d44_cli_revoke_refused_when_orphan_survives(
        env, fake_ao, tmp_path, monkeypatch):
    """F7: revoke ABORTS — the attempt quarantines holding its slots
    and the account stays active — when the unrecorded novel session
    cannot be confirmed dead."""
    from scopepilot import cli
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    branch = f"scopepilot/{att_id}/{head[:12]}"
    env.conn.execute(
        "UPDATE attempts SET state='running', runner='ao',"
        " external_handle=NULL WHERE attempt_id=?", (att_id,))
    _record_snapshot(env, att_id, branch)
    set_live_sessions(fake_ao, [
        live_session("sess-orphan", branch=branch)])
    real_run_ao = ao_agent.run_ao

    def zombie_kill(args, **kw):
        if args[:2] == ["session", "kill"]:
            return ""  # rc 0, but the session stays listed
        return real_run_ao(args, **kw)

    monkeypatch.setattr(ao_agent, "run_ao", zombie_kill)
    assert cli.main(["--data-dir", env.data_dir,
                     "account", "revoke", "--id", "a1"]) == 2
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert free_slots(env, "a1") == 0
    assert env.conn.execute(
        "SELECT lifecycle FROM accounts WHERE account_id='a1'"
    ).fetchone()[0] == "active"


def test_d44_cli_decision_ask_kills_only_latest_session(
        env, fake_ao, tmp_path):
    """D-44: `decision ask` (execution not retained) kills the AO
    session of the latest live attempt the ask will quarantine — and
    no other task's session — before the park."""
    from scopepilot import cli
    att_id = _spawned_attempt(env, fake_ao, tmp_path)
    head = attempt(env, att_id)["base_sha"]
    make_account(env, "a2", harness="claude-code")
    make_ao_task(env, "t2", "a2", base_sha=head)
    insert_ao_attempt(env, "att-other", task_id="t2", state="running",
                      account_id="a2", base_sha=head, fence=2)
    env.conn.execute(
        "UPDATE attempts SET external_handle='sess-other'"
        " WHERE attempt_id='att-other'")
    assert cli.main(["--data-dir", env.data_dir,
                     "decision", "ask", "--project", "p1",
                     "--class", "design_flaw", "--owner", "pm",
                     "--task", "t1"]) == 0
    assert attempt(env, att_id)["state"] == "quarantined"
    assert attempt(env, "att-other")["state"] == "running"
    kills = [c for c in fake_ao.calls() if c[:2] == ["session", "kill"]]
    assert kills == [["session", "kill", "sess-abc123",
                      "--project", "p1"]]


def test_d44_cli_revoke_inflight_empty_listing_quarantines(
        env, fake_ao, tmp_path):
    """F7: the exact race — revoke while `ao spawn` is still in flight
    sees an EMPTY listing, yet a session can still be created after
    release. The listing cannot prove otherwise, so the attempt
    quarantines retaining its slots and the revoke aborts (account
    stays active) instead of stranding the future orphan."""
    from scopepilot import cli
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    branch = f"scopepilot/{att_id}/{head[:12]}"
    env.conn.execute(
        "UPDATE attempts SET state='running', runner='ao',"
        " external_handle=NULL WHERE attempt_id=?", (att_id,))
    _record_snapshot(env, att_id, branch)
    set_live_sessions(fake_ao, [])  # spawn in flight: nothing yet
    assert cli.main(["--data-dir", env.data_dir,
                     "account", "revoke", "--id", "a1"]) == 2
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert free_slots(env, "a1") == 0
    assert env.conn.execute(
        "SELECT lifecycle FROM accounts WHERE account_id='a1'"
    ).fetchone()[0] == "active"
    # the session surfacing later is CAPTURED, not orphaned: the tick
    # warns about it, and `ao resolve` binds it onto the quarantined
    # attempt (fence already revoked, so it stays quarantined as
    # recorded evidence for the operator)
    set_live_sessions(fake_ao, [
        live_session("sess-late", branch=branch)])
    st = ao_agent.status(env.conn, "p1", now=env.clock.now())
    assert st["bound_sessions"] == []
    assert st["unaccounted_sessions"] == ["sess-late"]
    ao_agent.resolve_attempt(env.conn, att_id, session_id="sess-late",
                             now=env.clock.now())
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert att["external_handle"] == "sess-late"


def test_d44_cli_decision_ask_inflight_quarantines(
        env, fake_ao, tmp_path):
    """F7: `decision ask` (execution not retained) on a task whose AO
    attempt has an unresolved spawn aborts — the attempt quarantines
    retaining slots; no release can strand a not-yet-created session."""
    from scopepilot import cli
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    branch = f"scopepilot/{att_id}/{head[:12]}"
    env.conn.execute(
        "UPDATE attempts SET state='running', runner='ao',"
        " external_handle=NULL WHERE attempt_id=?", (att_id,))
    _record_snapshot(env, att_id, branch)
    set_live_sessions(fake_ao, [])
    assert cli.main(["--data-dir", env.data_dir,
                     "decision", "ask", "--project", "p1",
                     "--class", "design_flaw", "--owner", "pm",
                     "--task", "t1"]) == 2
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert free_slots(env, "a1") == 0


def test_d44_decision_ask_unclaimed_quarantines(
        env, fake_ao, tmp_path):
    """F7 companion: a NULL-handle AO attempt spawn_worker never
    claimed (runner != 'ao') provably launched nothing — the ask's
    pre-pass confirms no session, then the park fences and quarantines
    the attempt like any other (it held no slots to release)."""
    from scopepilot import cli
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    insert_ao_attempt(env, "att-unclaimed", state="running",
                      account_id="a1", base_sha=head, fence=2)
    assert cli.main(["--data-dir", env.data_dir,
                     "decision", "ask", "--project", "p1",
                     "--class", "design_flaw", "--owner", "pm",
                     "--task", "t1"]) == 0
    assert attempt(env, "att-unclaimed")["state"] == "quarantined"
    assert free_slots(env, "a1") == 1


def test_f12_tick_during_spawn_neither_binds_nor_alerts(
        env, fake_ao, tmp_path, monkeypatch):
    """F11/F12: a detection tick running while `ao spawn` is in flight
    leaves the just-created session as PENDING evidence — no premature
    bind, no false owner_alert — and spawn_worker's own final listing
    makes the exactly-one bind."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    real_run_ao = ao_agent.run_ao

    def tick_during_spawn(args, **kw):
        out = real_run_ao(args, **kw)
        if args[0] == "spawn":
            # the daemon created the session; a concurrent status tick
            # sees it while spawn_worker is still resolving
            scan = ao_agent.detect_unaccounted_sessions(
                env.conn, "p1", now=env.clock.now())
            assert scan["bound"] == []
            assert scan["unaccounted"] == []
        return out

    monkeypatch.setattr(ao_agent, "run_ao", tick_during_spawn)
    res = ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    assert res["session_id"] == "sess-abc123"
    att = attempt(env, att_id)
    assert att["state"] == "running"
    assert att["external_handle"] == "sess-abc123"
    assert env.conn.execute(
        "SELECT 1 FROM events WHERE kind='ao.session_orphaned'"
        " AND attempt_id=?", (att_id,)).fetchone() is None


def test_f15_handoff_parked_unresolved_spawn_refused(
        env, fake_ao, tmp_path):
    """F15: `attempt handoff` on a decision-parked (waiting_decision)
    claimed AO attempt whose spawn outcome is unresolved is refused —
    the source quarantines holding its slots, no successor is minted."""
    from scopepilot import cli
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    branch = f"scopepilot/{att_id}/{head[:12]}"
    env.conn.execute(
        "UPDATE attempts SET state='waiting_decision', runner='ao',"
        " external_handle=NULL WHERE attempt_id=?", (att_id,))
    _record_snapshot(env, att_id, branch)
    assert cli.main(["--data-dir", env.data_dir, "attempt", "handoff",
                     "--id", att_id, "--backend", "fake",
                     "--reason", "reroute"]) == 2
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert free_slots(env, "a1") == 0
    assert env.conn.execute(
        "SELECT COUNT(*) FROM events WHERE kind='attempt.handoff'"
    ).fetchone()[0] == 0


def test_f15_stop_parked_unresolved_spawn_quarantines(
        env, fake_ao, tmp_path):
    """F7/F15: `attempt stop` on a decision-parked claimed AO attempt
    routes through the unresolved-spawn contract — quarantine holding
    slots, not release."""
    from scopepilot import cli
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    branch = f"scopepilot/{att_id}/{head[:12]}"
    env.conn.execute(
        "UPDATE attempts SET state='waiting_decision', runner='ao',"
        " external_handle=NULL WHERE attempt_id=?", (att_id,))
    _record_snapshot(env, att_id, branch)
    assert cli.main(["--data-dir", env.data_dir,
                     "attempt", "stop", "--id", att_id]) == 2
    att = attempt(env, att_id)
    assert att["state"] == "quarantined"
    assert free_slots(env, "a1") == 0


# ------------------------------------------------- AC-5: removal

def test_ac5_orchestrator_mode_removed(env, fake_ao, tmp_path):
    """AC-5: the orchestrator-mode surface is gone — no enable/disable
    entry points, no snapshot/restore helpers, no packaged rules
    template, no config-writing argv anywhere in the module — and none
    of the banned runtime AO helpers (project/agent/account) survive."""
    for name in ("enable", "disable", "RULES_TEMPLATE_PATH",
                 "DEFAULT_REPO_RULES_RELPATH", "DEFAULT_RULES_CONTENT",
                 "_ORCH_CONFIG_KEYS", "_write_rules_file",
                 "_restore_argv", "_latest_orch_snapshot",
                 "_active_enable_event", "_install_matches",
                 # banned runtime AO calls and the removed machinery
                 "_project", "_supported_agents", "_ao_accounts",
                 "_verify_harness_authorized", "_daemon_binding_ref",
                 "_parse_session_id", "_FOREIGN_ATTEMPT_PREFIX",
                 "_shadow_attempt_id", "_shadow_slot_held",
                 "_ensure_shadow_intent", "_quarantine_foreign_session",
                 "_match_foreign_account"):
        assert not hasattr(ao_agent, name), name
    assert not (Path(ao_agent.__file__).parent
                / "templates" / "ao").exists()
    # every string literal reachable as argv material (docstrings and
    # comments are not argv) must never name a config-writing flag
    import ast
    tree = ast.parse(Path(ao_agent.__file__).read_text())
    doc_consts = {id(n.value) for n in ast.walk(tree)
                  if isinstance(n, ast.Expr)
                  and isinstance(n.value, ast.Constant)}
    literals = {n.value for n in ast.walk(tree)
                if isinstance(n, ast.Constant)
                and isinstance(n.value, str)
                and id(n) not in doc_consts}
    for forbidden in ("set-config", "--config-json", "--clear"):
        for lit in literals:
            assert forbidden not in lit, (forbidden, lit[:80])


def test_ac5_no_config_write_argv_recorded(env, fake_ao, tmp_path):
    """AC-5: exercising the whole remaining surface (spawn-worker +
    the `ao sessions` listing/detection) records only calls inside the
    allowed runtime
    command set — spawn, session ls, session kill — never a
    set-config, --config-json, --clear, project/agent/account call."""
    head, _ = _ao_env(env, fake_ao, tmp_path)
    make_ao_task(env, "t1", "a1", base_sha=head)
    att_id = reserve_attempt(env)
    ao_agent.spawn_worker(env.conn, att_id, now=env.clock.now())
    set_live_sessions(fake_ao, [live_session("sess-rogue")])
    ao_agent.status(env.conn, "p1", now=env.clock.now())
    for call in fake_ao.calls():
        assert "set-config" not in call
        assert "--config-json" not in call
        assert "--clear" not in call
    allowed = {("spawn",), ("session", "ls"), ("session", "kill")}
    for c in fake_ao.calls():
        head_args = tuple(c[:2]) if c[:1] == ["session"] else tuple(c[:1])
        assert head_args in allowed
    assert not any(c[:2] == ["project", "set-config"]
                   for c in fake_ao.calls())


def test_ac5_cli_ao_contract_is_d161_adapter(fake_ao, tmp_path,
                                           capsys):
    """AC-5 + D-161: the `scopepilot ao` CLI surface — `sessions` is
    the runtime session listing (connect/migrate + ao_agent.status),
    while `enable`/`disable`/`status` are the rules-adapter commands
    dispatched BEFORE connect/migrate: they never create
    scopepilot.db, `status` prints the adapter state word
    (enabled|disabled|drifted) instead of a session payload, `enable`
    requires --harness claude-code|codex, and `disable` refuses
    without saved state before any AO call."""
    from scopepilot import cli
    add_ao_project(fake_ao, "p1", tmp_path / "p1-repo")
    d = str(tmp_path / "d")

    # `ao status` reports the adapter state — one read-only
    # `project get`, no data dir or DB created.
    assert cli.main(["--data-dir", d, "ao", "status", "p1"]) == 0
    assert capsys.readouterr().out.strip() == "disabled"
    assert not Path(d).exists()
    assert fake_ao.calls() == [["project", "get", "p1", "--json"]]

    # `ao enable` requires --harness (claude-code|codex) — argparse
    # rejects a missing or unknown harness before any dispatch.
    for argv in (["ao", "enable", "p1"],
                 ["ao", "enable", "p1", "--harness", "bogus"]):
        with pytest.raises(SystemExit) as ei:
            cli.main(["--data-dir", d] + argv)
        assert ei.value.code == 2
    capsys.readouterr()
    assert not Path(d).exists()

    # `ao disable` with no saved state refuses BEFORE any AO call.
    calls_before = list(fake_ao.calls())
    assert cli.main(["--data-dir", d, "ao", "disable", "p1"]) == 2
    assert "no saved orchestrator state" in capsys.readouterr().err
    assert fake_ao.calls() == calls_before
    assert not Path(d).exists()

    # `ao enable --harness` is the adapter path: the prior
    # orchestrator is snapshotted under <data>/ao-adapter/ (never
    # scopepilot.db); when the daemon write fails the saved state is
    # kept and the error reports where to restore it from.
    assert cli.main(["--data-dir", d, "ao", "enable", "p1",
                     "--harness", "claude-code"]) == 2
    assert "prior orchestrator state preserved" in \
        capsys.readouterr().err
    assert json.loads(
        (Path(d) / "ao-adapter" / "p1.json").read_text()) == {
        "orchestrator": {"agent": "other-orch", "agentConfig": {"x": 1}}}
    assert not (Path(d) / "scopepilot.db").exists()

    # `ao sessions` is the runtime command: it connects + migrates and
    # prints the ao_agent.status payload (the former `ao status`
    # shape) — sessions, unaccounted_sessions, bound_sessions.
    assert cli.main(["--data-dir", d, "ao", "sessions", "p1"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["project_id"] == "p1"
    assert out["sessions"] == []
    assert out["unaccounted_sessions"] == []
    assert (Path(d) / "scopepilot.db").exists()
