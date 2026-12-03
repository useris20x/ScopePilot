"""M27C-F fixes: operator legacy resolution CLI, diagnostic quota
classification, failover model pinning and the /proc scan race."""

import builtins
import hashlib
import io
import json
import os

import pytest

from scopepilot import accounts, autopilot, outputs, scheduler
from scopepilot.cli import main as cli_main
from scopepilot.policy import load_policy
from scopepilot.runners import LocalRunner
from helpers import (attempt_row, exact, make_account, make_task, pool,
                     task_row)


GRANT = ("p1", "worker", "fake")


def _write_policy(tmp_path, models):
    path = tmp_path / "policy-m27c.toml"
    path.write_text(
        """spend_limit_usd = 0

[roles]
worker = { mode = "pool", name = "workers" }
critic = { mode = "pool", name = "critics" }

[tiers]
A = "critics"
B = "critics"
C = "none"

[models]
""" + models)
    return load_policy(str(path))


def _catalog_account(env, account_id, models, *, pools=("workers",)):
    make_account(env, account_id, pools=pools, grants=[GRANT])
    accounts.upsert_catalog_meta(
        env.conn, account_id, agent_id="test-agent", now=env.clock.now())
    accounts.sync_account_models(
        env.conn, account_id,
        {mid: {"tier": "paid" if paid else "free", "paid": paid,
               "roles": ["worker"]}
         for mid, paid in models},
        now=env.clock.now())


def _finish(env, att, output="", *, log="plain failure", exit_code=1):
    handle = att["external_handle"]
    state = env.runner._load()
    state["handles"][handle].update(
        status="finished", output=output, log=log, exit_code=exit_code)
    env.runner._save(state)


def _tick(env, policy):
    return autopilot.tick(env.conn, "p1", {"fake": env.runner},
                          now=env.clock.now(), policy=policy)


def _proof(path, pid, nonce="m27c-legacy-proof"):
    path.write_text(json.dumps(
        {"pid": pid, "nonce": nonce, "complete": True, "members": {}}))
    return hashlib.sha256(nonce.encode()).hexdigest()


def _seed_quarantined_local(env, tmp_path, attempt_id="att-m27c-legacy"):
    account_id = "acct-m27c-legacy"
    task_id = "task-m27c-legacy"
    handle = f"local-{attempt_id}"
    make_account(env, account_id, grants=[("p1", "worker", "local")])
    make_task(env, task_id, selector=exact(account_id), backend="local")
    env.conn.execute(
        "UPDATE tasks SET status='in_progress' WHERE task_id=?", (task_id,))
    cur = env.conn.execute(
        "INSERT INTO fences (attempt_id, created_at) VALUES (?, ?)",
        (attempt_id, str(env.clock.now())))
    fence = cur.lastrowid
    env.conn.execute(
        "UPDATE tasks SET active_fence=? WHERE task_id=?", (fence, task_id))
    env.conn.execute(
        "INSERT INTO attempts (attempt_id, project_id, task_id, task_revision,"
        " role, backend, account_id, state, packet_digest, fence,"
        " external_handle, runner, deadline_at, created_at, updated_at)"
        " VALUES (?, 'p1', ?, 1, 'worker', 'local', ?, 'quarantined',"
        " 'digest', ?, ?, 'local', ?, ?, ?)",
        (attempt_id, task_id, account_id, fence, handle,
         env.clock.now() + 3600, str(env.clock.now()), str(env.clock.now())))
    env.conn.execute(
        "INSERT INTO dispatch_intents (intent_id, attempt_id, packet_digest,"
        " status, created_at) VALUES (?, ?, 'digest', 'launched', ?)",
        (f"di-{attempt_id}", attempt_id, str(env.clock.now())))
    proof_path = tmp_path / f"proof-{attempt_id}.json"
    nonce_hash = _proof(proof_path, 99999999)
    runner = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))
    state = runner._load()
    state["handles"][handle] = {
        "attempt_id": attempt_id,
        "pid": 99999999,
        "proc_identity": ["boot", "missing"],
        "pgid": 99999999,
        "sid": 99999999,
        "exit_proof_path": str(proof_path),
        "exit_proof_nonce_sha256": nonce_hash,
        "tree_members": {},
        "tree_exit_proof": "supervisor-empty-v1",
        "status": "cancelled",
    }
    runner._save(state)
    return attempt_id


@pytest.mark.unit
def test_ac_f3_provider_diagnostic_quota_overrides_missing_log_signature(
        env, monkeypatch):
    """AC-F3: when the output/log heuristic has no provider signature, the
    bounded supervisor diagnostic's quota outcome classifies the loss as
    quota instead of charging the task budget as unknown/incorrect."""
    make_account(env, "acc-a", pools=("workers",), grants=[GRANT])
    make_account(env, "acc-b", pools=("workers",), grants=[GRANT])
    make_task(env, "t1", selector=pool("workers"))
    policy = load_policy()
    att = attempt_row(env, _tick(env, policy).dispatched["launched"][0])
    monkeypatch.setattr(
        env.runner, "read_provider_diagnostic",
        lambda attempt_id: {
            "quota_classifier": {"outcome": "quota", "rate_limited": True}
        },
        raising=False)
    res = outputs.parse_output("worker", None)

    failure = autopilot._fail_attempt(
        env.conn, att, res, "", policy, "p1", env.clock.now(),
        diagnostics={"exit_code": 1}, runner=env.runner)

    assert failure.error_class == "quota"
    assert failure.counts_against_budget is False
    assert "provider diagnostic" in failure.evidence
    health = env.conn.execute(
        "SELECT health, cooldown_until FROM accounts WHERE account_id='acc-a'"
    ).fetchone()
    assert health["health"] == "cooldown"
    assert health["cooldown_until"] == env.clock.now() + 3600
    event = env.conn.execute(
        "SELECT payload FROM events WHERE kind='attempt.failed'"
        " AND attempt_id=?", (att["attempt_id"],)).fetchone()
    assert json.loads(event["payload"])["error_class"] == "quota"
    assert task_row(env, "t1")["repair_count"] == 0


@pytest.mark.unit
def test_ac_f3_provider_diagnostic_quota_applies_to_no_signature_failure(
        env, monkeypatch):
    """AC-F3: a valid artifact whose nonzero exit has no provider log
    signature remains eligible for the structured quota diagnostic."""
    make_account(env, "acc-a", pools=("workers",), grants=[GRANT])
    make_account(env, "acc-b", pools=("workers",), grants=[GRANT])
    make_task(env, "t1", selector=pool("workers"))
    policy = load_policy()
    att = attempt_row(env, _tick(env, policy).dispatched["launched"][0])
    candidate = "c" * 40
    doc = {
        "schema_version": 1,
        "project_id": "p1",
        "task_id": att["task_id"],
        "task_revision": f"{att['task_id']}-r{att['task_revision']}",
        "attempt_id": att["attempt_id"],
        "candidate_sha": candidate,
        "changed_files": [{"path": "src/x.py", "change": "modified"}],
        "ac_map": [],
        "checks": [],
        "risks": [],
    }
    res = outputs.parse_output("worker", json.dumps(doc)).expect(
        project_id="p1", task_id=att["task_id"],
        task_revision=f"{att['task_id']}-r{att['task_revision']}",
        attempt_id=att["attempt_id"], candidate_sha=candidate)
    assert res.ok
    monkeypatch.setattr(
        env.runner, "read_provider_diagnostic",
        lambda attempt_id: {"quota_classifier": {"outcome": "quota"}},
        raising=False)

    failure = autopilot._fail_attempt(
        env.conn, att, res, "worker exited without provider detail", policy,
        "p1", env.clock.now(), diagnostics={"exit_code": 1},
        runner=env.runner)

    assert failure.error_class == "quota"
    assert failure.counts_against_budget is False


@pytest.mark.unit
def test_ac_f3_binding_mismatch_is_not_reclassified_as_quota(
        env, monkeypatch):
    """AC-F3/T3: a valid artifact bound to the wrong subject stays
    incorrect_result even when provider diagnostics also report quota."""
    make_account(env, "acc-a", pools=("workers",), grants=[GRANT])
    make_task(env, "t1", selector=pool("workers"))
    policy = load_policy()
    att = attempt_row(env, _tick(env, policy).dispatched["launched"][0])
    doc = {
        "schema_version": 1,
        "project_id": "p1",
        "task_id": "other-task",
        "task_revision": "other-task-r1",
        "attempt_id": att["attempt_id"],
        "candidate_sha": "c" * 40,
        "changed_files": [{"path": "src/x.py", "change": "modified"}],
        "ac_map": [],
        "checks": [],
        "risks": [],
    }
    res = outputs.parse_output("worker", json.dumps(doc)).expect(
        project_id="p1", task_id=att["task_id"],
        task_revision=f"{att['task_id']}-r{att['task_revision']}",
        attempt_id=att["attempt_id"], candidate_sha="c" * 40)
    assert res.error == outputs.BINDING_MISMATCH
    monkeypatch.setattr(
        env.runner, "read_provider_diagnostic",
        lambda attempt_id: {"quota_classifier": {"outcome": "quota"}},
        raising=False)

    failure = autopilot._fail_attempt(
        env.conn, att, res, "", policy, "p1", env.clock.now(),
        diagnostics={"exit_code": 1}, runner=env.runner)

    assert failure.error_class == "incorrect_result"
    assert failure.counts_against_budget is True


@pytest.mark.unit
@pytest.mark.parametrize("evidence", [
    "worker report missing",
    "worker report unparsable: no JSON object in output",
    "output binds a different subject",
    "unusable role output (schema_invalid)",
])
def test_ac_f3_established_incorrect_result_survives_quota_diagnostic(evidence):
    """AC-F3/AC-R3 regression: synthetic established artifact failures —
    especially worker-report failures — are never reclassified as quota."""
    class Runner:
        def read_provider_diagnostic(self, attempt_id):
            return {"quota_classifier": {"outcome": "quota"}}

    failure = outputs.Failure("incorrect_result", True, evidence)

    assert autopilot._diagnostic_quota_failure(
        failure, Runner(), "att-report") is failure


@pytest.mark.unit
def test_ac_f3_exact_no_signature_failure_keeps_quota_fallback():
    """AC-F3: the exact no-signature terminal classification remains eligible
    for the structured provider diagnostic fallback."""
    class Runner:
        def read_provider_diagnostic(self, attempt_id):
            return {"quota_classifier": {"outcome": "quota"}}

    failure = outputs.Failure(
        "incorrect_result", True, "no failure signature found")

    out = autopilot._diagnostic_quota_failure(failure, Runner(), "att-nosig")

    assert out.error_class == "quota"
    assert out.counts_against_budget is False


@pytest.mark.integration
@pytest.mark.parametrize(
    ("output_text", "report_log", "expected_evidence"),
    [
        (None, outputs.worker_report_channel_log("missing"),
         "worker report missing"),
        ("not json", outputs.worker_report_channel_log(),
         "worker report unparsable:"),
    ],
)
def test_ac_f3_worker_report_failure_precedes_quota_diagnostic(
        env, monkeypatch, output_text, report_log, expected_evidence):
    """Cross-AC regression through the real autopilot collection path: a
    successful worker with a missing/unparsable report stays incorrect_result
    even when the trusted provider diagnostic concurrently reports quota."""
    make_account(env, "acc-a", pools=("workers",), grants=[GRANT])
    make_task(env, "t1", selector=pool("workers"))
    policy = load_policy()
    att = attempt_row(env, _tick(env, policy).dispatched["launched"][0])
    _finish(env, att, output=output_text, log=report_log, exit_code=0)
    monkeypatch.setattr(
        env.runner, "read_provider_diagnostic",
        lambda attempt_id: {"quota_classifier": {"outcome": "quota"}},
        raising=False)

    ticked = _tick(env, policy)

    entry = next(e for e in ticked.collected
                 if e["attempt_id"] == att["attempt_id"])
    assert entry["error_class"] == "incorrect_result"
    event = env.conn.execute(
        "SELECT payload FROM events WHERE kind='attempt.failed'"
        " AND attempt_id=?", (att["attempt_id"],)).fetchone()
    payload = json.loads(event["payload"])
    assert payload["error_class"] == "incorrect_result"
    assert payload["counts_against_budget"] is True
    assert task_row(env, "t1")["repair_count"] == 1
    assert env.conn.execute(
        "SELECT health FROM accounts WHERE account_id='acc-a'"
    ).fetchone()["health"] == "ok"

    res = outputs.parse_output("worker", output_text)
    direct = outputs.classify_failure(res, report_log, exit_code=0)
    assert direct.error_class == "incorrect_result"
    assert direct.evidence.startswith(expected_evidence)


@pytest.mark.unit
def test_ac_f4_failover_preserves_model_when_next_account_offers_it(
        env, tmp_path):
    """AC-F4: the failover retry is pinned as exact account + the same
    model when that model is offered by the failover account's catalog."""
    policy = _write_policy(
        tmp_path,
        '"backend-default" = { paid = false }\n'
        '"source-model" = { paid = false }\n')
    _catalog_account(env, "acc-a", [("source-model", False)])
    _catalog_account(env, "acc-b", [("source-model", False)])
    make_task(env, "t1", selector={
        "mode": "exact", "id": "acc-a", "model": "source-model"})
    att = attempt_row(env, _tick(env, policy).dispatched["launched"][0])
    assert att["account_id"] == "acc-a"
    _finish(env, att)

    ticked = _tick(env, policy)

    retry = json.loads(task_row(env, "t1")["account_selector"])
    assert retry == {"mode": "exact", "id": "acc-b", "model": "source-model"}
    assert ticked.dispatched["launched"]
    new_att = attempt_row(env, ticked.dispatched["launched"][0])
    assert new_att["account_id"] == "acc-b"
    assert json.loads(new_att["account_selector"])["model"] == "source-model"


@pytest.mark.unit
def test_ac_f4_failover_selects_catalog_allowed_policy_free_model(
        env, tmp_path):
    """AC-F4: cross-provider failover does not pin a model the new account
    does not offer; it chooses an available catalog model that the task
    policy permits instead of silently running the backend default."""
    policy = _write_policy(
        tmp_path,
        '"backend-default" = { paid = false }\n'
        '"source-model" = { paid = false }\n'
        '"fallback-model" = { paid = false }\n')
    _catalog_account(env, "acc-a", [("source-model", False)])
    _catalog_account(env, "acc-b", [("fallback-model", False)])
    make_task(env, "t1", selector={
        "mode": "exact", "id": "acc-a", "model": "source-model"})
    att = attempt_row(env, _tick(env, policy).dispatched["launched"][0])
    _finish(env, att)

    ticked = _tick(env, policy)

    retry = json.loads(task_row(env, "t1")["account_selector"])
    assert retry == {"mode": "exact", "id": "acc-b", "model": "fallback-model"}
    new_att = attempt_row(env, ticked.dispatched["launched"][0])
    assert new_att["account_id"] == "acc-b"
    assert json.loads(new_att["account_selector"])["model"] == "fallback-model"


@pytest.mark.unit
def test_ac_f4_without_permitted_model_task_waits_when_default_not_allowed(
        env, tmp_path):
    """AC-F4: if no catalog model on the failover account is permitted and
    the policy does not authorize the backend-default classification, the
    task waits rather than silently dropping the model constraint."""
    policy = _write_policy(
        tmp_path,
        '"source-model" = { paid = false }\n')
    _catalog_account(env, "acc-a", [("source-model", False)])
    _catalog_account(env, "acc-b", [])
    make_task(env, "t1", selector={
        "mode": "exact", "id": "acc-a", "model": "source-model"})
    att = attempt_row(env, _tick(env, policy).dispatched["launched"][0])
    _finish(env, att)

    ticked = _tick(env, policy)

    assert task_row(env, "t1")["status"] == "waiting"
    assert json.loads(task_row(env, "t1")["account_selector"]) == {
        "mode": "exact", "id": "acc-a", "model": "source-model"}
    assert ticked.dispatched["launched"] == []


@pytest.mark.unit
def test_ac_f4_modelless_failover_requires_policy_permitted_backend_default(
        env, tmp_path):
    """AC-F4: when no concrete catalog model is usable, dropping the model
    is allowed only because the policy declares backend-default as free;
    the retry selector then deliberately carries no model."""
    policy = _write_policy(
        tmp_path,
        '"backend-default" = { paid = false }\n'
        '"source-model" = { paid = false }\n')
    _catalog_account(env, "acc-a", [("source-model", False)])
    _catalog_account(env, "acc-b", [])
    make_task(env, "t1", selector={
        "mode": "exact", "id": "acc-a", "model": "source-model"})
    att = attempt_row(env, _tick(env, policy).dispatched["launched"][0])
    _finish(env, att)

    ticked = _tick(env, policy)

    assert json.loads(task_row(env, "t1")["account_selector"]) == {
        "mode": "exact", "id": "acc-b"}
    assert ticked.dispatched["launched"]
    assert attempt_row(env, ticked.dispatched["launched"][0])["account_id"] == "acc-b"


@pytest.mark.integration
def test_ac_f2_attempt_resolve_cli_prints_json_result(env, tmp_path, capsys):
    """AC-F2 CLI integration: `scopepilot attempt resolve --id` invokes the
    legacy-quarantine resolver on the tmp data dir and prints its JSON."""
    attempt_id = _seed_quarantined_local(env, tmp_path)

    rc = cli_main(["--data-dir", env.data_dir,
                   "attempt", "resolve", "--id", attempt_id])

    captured = capsys.readouterr()
    assert rc == 0
    assert captured.err == ""
    out = json.loads(captured.out)
    assert out["attempt_id"] == attempt_id
    assert out["state"] == "stopped"
    assert out["classification"] == "unproven"
    assert out["deficit_cleared"] is False
    assert attempt_row(env, attempt_id)["state"] == "stopped"


@pytest.mark.integration
def test_ac_f2_attempt_resolve_cli_preserves_non_local_refusal(
        env, capsys):
    """AC-F2: non-local attempts are refused by the same resolver error path
    rather than receiving a CLI-specific bypass."""
    make_account(env, "acct-fake", grants=[GRANT])
    make_task(env, "task-fake", selector=exact("acct-fake"))
    env.conn.execute(
        "INSERT INTO attempts (attempt_id, project_id, task_id, task_revision,"
        " role, backend, account_id, state, created_at, updated_at)"
        " VALUES ('att-fake', 'p1', 'task-fake', 1, 'worker', 'fake',"
        " 'acct-fake', 'quarantined', '0', '0')")

    rc = cli_main(["--data-dir", env.data_dir,
                   "attempt", "resolve", "--id", "att-fake"])

    captured = capsys.readouterr()
    assert rc == 2
    assert "only local attempts" in captured.err
    assert captured.out == ""


@pytest.mark.integration
def test_ac_f2_attempt_resolve_cli_preserves_ambiguous_refusal(
        env, tmp_path, capsys):
    """AC-F2: ambiguous legacy evidence is still refused exactly by the
    resolver; the CLI is only the operator-facing wrapper."""
    attempt_id = _seed_quarantined_local(env, tmp_path)
    runner = LocalRunner(os.path.join(env.data_dir, "local-runner.json"))
    state = runner._load()
    state["handles"][f"local-{attempt_id}"]["exit_proof_nonce_sha256"] = "0" * 64
    runner._save(state)

    rc = cli_main(["--data-dir", env.data_dir,
                   "attempt", "resolve", "--id", attempt_id])

    captured = capsys.readouterr()
    assert rc == 2
    assert "ambiguous" in captured.err
    assert captured.out == ""
    assert attempt_row(env, attempt_id)["state"] == "quarantined"


@pytest.mark.unit
def test_ac_f1_proc_scan_vanished_pid_is_absent_not_incomplete(monkeypatch):
    """AC-F1: ESRCH/ENOENT while reading a pid means that pid exited during
    the scan; other read errors still make the proc table incomplete."""
    from scopepilot import runners

    real_open = builtins.open
    monkeypatch.setattr(os, "listdir",
                        lambda path: ["123", "124", "125", "126", "abc"])

    def fake_open(path, *args, **kwargs):
        if path == "/proc/sys/kernel/random/boot_id":
            return io.StringIO("boot\n")
        if path == "/proc/123/stat":
            raise ProcessLookupError(3, "No such process")
        if path == "/proc/124/stat":
            raise FileNotFoundError(2, "No such file or directory")
        if path == "/proc/125/stat":
            raise PermissionError(13, "Permission denied")
        if path == "/proc/126/stat":
            fields = (["S", "1", "126", "126"] + ["0"] * 15 + ["12345"])
            return io.StringIO(f"126 (worker) {' '.join(fields)}")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", fake_open)
    table = runners._read_proc_table()

    assert 123 not in table
    assert 124 not in table
    assert 126 in table
    assert table.incomplete is True
    assert len(table.errors) == 1
    assert table.errors[0].startswith("pid 125:")
