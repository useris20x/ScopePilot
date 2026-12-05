"""Opt-in live MVP release rehearsal.

Runs the notes release contract with two real, independently authorized
same-harness Devin worker accounts inside the production sandbox path.
It is deliberately excluded from normal engineering runs; set
SCOPEPILOT_LIVE_RELEASE=1. Evidence JSON is written to
SCOPEPILOT_RELEASE_EVIDENCE or the pytest tmpdir. No provider log or
credential file is read.
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parent.parent))

from scopepilot import agent_catalog, promotion, scheduler
from test_m25_shadow import cutover_project_live, write_empty_teamrun_ledger

PID = "notes-live"


def _last_json(text):
    decoder = json.JSONDecoder()
    starts = [i for i, ch in enumerate(text) if ch == "{"]
    for start in reversed(starts):
        try:
            obj, end = decoder.raw_decode(text[start:])
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and not text[start + end:].strip():
            return obj
    raise AssertionError("review produced no JSON object: " + text[-500:])


def _git(cwd, *args, check=True):
    return subprocess.run(["git", *args], cwd=str(cwd), text=True,
                          capture_output=True, check=check)


@pytest.mark.live
@pytest.mark.skipif(os.environ.get("SCOPEPILOT_LIVE_RELEASE") != "1",
                    reason="set SCOPEPILOT_LIVE_RELEASE=1 to run live release rehearsal")
def test_live_notes_release_rehearsal(tmp_path):
    data = tmp_path / "data"
    seed = tmp_path / "seed"
    evidence_dir = Path(os.environ.get(
        "SCOPEPILOT_RELEASE_EVIDENCE", str(tmp_path / "evidence")))
    evidence_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(evidence_dir, 0o700)

    def command_version(argv):
        exe = shutil.which(argv[0])
        if not exe:
            return {"available": False, "argv": argv}
        proc = subprocess.run([exe, *argv[1:]], text=True,
                              capture_output=True, timeout=15)
        text = (proc.stdout or proc.stderr).strip().splitlines()
        return {"available": proc.returncode == 0, "argv": argv,
                "version": text[0] if text else "",
                "returncode": proc.returncode}

    repo_dir = Path(__file__).parent
    tracked_status = _git(
        repo_dir, "status", "--porcelain", "--untracked-files=no").stdout
    evidence = {"schema": "scopepilot.live-release-evidence/v1",
                "project_id": PID, "spend_limit_usd": 0,
                "source": {
                    "git_head": _git(repo_dir, "rev-parse", "HEAD").stdout.strip(),
                    "tracked_tree_clean": not tracked_status.strip(),
                },
                "versions": {
                    "python": sys.version.split()[0],
                    "devin": command_version(["devin", "version"]),
                    "codex": command_version(["codex", "--version"]),
                    "bwrap": command_version(["bwrap", "--version"]),
                    "slirp4netns": command_version(["slirp4netns", "--version"]),
                    "acpx": command_version(["acpx", "--version"]),
                    "ao": command_version(["ao", "--version"]),
                },
                "accounts": {}, "attempts": {}, "reviews": {},
                "checks": {}, "receipts": {},
                "gaps": [
                    "account identity is operator-attested; provider-verified identity and authenticated canaries are not claimed",
                    "evidence is host-specific to the enrolled devin/devin-kk local-worker and read-only Codex review configuration",
                    "fresh acpx-to-AO and second-workstation handoff rehearsal remain future hardening evidence, not part of this MVP release proof",
                    "the verifier host root remains visible read-only, so undeclared readable host inputs are outside input-digest evidence",
                ]}

    def save_evidence():
        path = evidence_dir / "release-evidence.json"
        path.write_text(json.dumps(evidence, indent=2, sort_keys=True))
        os.chmod(path, 0o600)

    def cli_raw(*args, timeout=90, data_dir=None):
        return subprocess.run(
            [sys.executable, "-m", "scopepilot", "--data-dir",
             str(data_dir or data), *map(str, args)],
            text=True, capture_output=True, timeout=timeout)

    def cli(*args, timeout=90, data_dir=None):
        proc = cli_raw(*args, timeout=timeout, data_dir=data_dir)
        assert proc.returncode == 0, (
            f"{args}: rc={proc.returncode}\nSTDOUT:\n{proc.stdout}\n"
            f"STDERR:\n{proc.stderr}")
        return json.loads(proc.stdout)

    def save_receipt(name):
        evidence["receipts"][name] = cli("receipt", "--project", PID)
        save_evidence()

    def codex_review(name, cwd, prompt, profile):
        codex = shutil.which("codex")
        assert codex, "codex CLI required for live review"
        env = os.environ.copy()
        env["CODEX_HOME"] = str(Path.home() / profile)
        proc = subprocess.run(
            [codex, "exec", "--skip-git-repo-check", "--model", "gpt-6.1-terra",
             "--sandbox", "read-only", prompt],
            cwd=str(cwd), env=env, text=True, capture_output=True,
            timeout=300)
        assert proc.returncode == 0, proc.stderr[-1000:]
        review = _last_json(proc.stdout)
        stdout_path = evidence_dir / f"review-{name}.stdout.txt"
        stdout_path.write_text(proc.stdout)
        os.chmod(stdout_path, 0o600)
        evidence["reviews"][name] = {
            "account_profile": profile, "model": "gpt-6.1-terra",
            "verdict": review.get("verdict"),
            "findings": review.get("findings", []),
            "confirmations": review.get("confirmations", {}),
            "stdout_path": str(stdout_path),
            "stdout_sha256": hashlib.sha256(proc.stdout.encode()).hexdigest(),
        }
        save_evidence()
        assert review.get("verdict") == "PASS", review
        assert review.get("confirmations"), review
        return review

    def wait_candidate(attempt, timeout=900):
        ref = f"refs/scopepilot/attempts/{attempt}/candidate"
        repos = [data / "repos" / f"{PID}.git", data / "inbox" / f"{attempt}.git"]
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for repo in repos:
                r = _git(repo, "rev-parse", "--verify", ref, check=False)
                if r.returncode == 0:
                    return r.stdout.strip()
            time.sleep(5)
        status = cli("run", "status", "--project", PID)
        raise AssertionError(f"candidate for {attempt} not visible; status={status}")

    def wait_report(attempt, timeout=180):
        path = data / "inbox" / f"{attempt}.git" / "worker-report.json"
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if path.exists():
                return json.loads(path.read_text())
            time.sleep(2)
        raise AssertionError(f"worker report missing for {attempt}: {path}")

    def review_checkout(name, sha, attempt, prompt, profile):
        wd = tmp_path / f"review-{name}"
        wd.mkdir()
        _git(wd, "init", "-q")
        _git(wd, "fetch", str(data / "repos" / f"{PID}.git"),
             f"refs/scopepilot/attempts/{attempt}/candidate" if attempt
             else "refs/heads/staging")
        _git(wd, "checkout", "-q", "FETCH_HEAD")
        assert _git(wd, "rev-parse", "HEAD").stdout.strip() == sha
        return codex_review(name, wd, prompt, profile)

    def wait_terminal_evidence(attempt, timeout=45):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            cli("reconcile", timeout=120)
            row = cli("attempt", "show", attempt)
            if row.get("exit_code") is not None or row.get("exit_signal"):
                return row
            time.sleep(1)
        raise AssertionError(f"terminal diagnostics missing for {attempt}")

    def run_worker(task_id, account, criterion, review_profile):
        out = cli("run", "start", "--project", PID, "--worker-slots", "2")
        assert len(out["launched"]) == 1, out
        attempt = out["launched"][0]
        attempt_row = cli("attempt", "show", attempt)
        assert attempt_row["account_id"] == account, attempt_row
        if "first_action" not in evidence["receipts"]:
            save_receipt("first_action")
        sha = wait_candidate(attempt)
        report = wait_report(attempt)
        assert report["attempt_id"] == attempt
        assert report["candidate_sha"] == sha
        digest = scheduler.packet_digest(report)
        sub = cli("attempt", "submit", "--id", attempt, "--candidate", sha,
                  "--idempotency-key", f"{task_id}-submission",
                  "--report-digest", digest,
                  "--report-json", json.dumps(report))
        verification = cli("submission", "verify", "--attempt", attempt,
                           "--project", PID, timeout=180)
        assert verification["problems"] == [], verification
        trusted_refs = ", ".join(verification["check_results"])
        review = review_checkout(
            f"task-{task_id}", sha, attempt,
            "Review this worker candidate for correctness, scope discipline, "
            "security and whether it implements the requested notes API. "
            f"The coordinator's trusted verifier already ran the approved "
            f"behavioral check on exact SHA {sha}; passing result ids: "
            f"{trusted_refs}. Do not rerun the check or treat this read-only "
            "review environment's inability to execute writes as a defect. "
            "Assess the implementation and whether that behavioral evidence "
            "is adequate for the contracted criterion. Reply only compact "
            "one-line JSON {\"verdict\":\"PASS\",\"findings\":[],"
            "\"confirmations\":{\"criterion\":\"result-id: reason\"}} "
            "or {\"verdict\":\"FAIL\",\"findings\":[\"...\"],"
            "\"confirmations\":{}}. "
            f"Use {criterion} as the confirmations key and name the trusted "
            "result id in its value.",
            review_profile)
        verdict = cli(
            "gate", "verdict", "--review-job", f"live-review-{task_id}",
            "--gate", "task", "--project", PID, "--subject", f"{task_id}-r1",
            "--criteria-rev", "1", "--verdict", "PASS", "--candidate-sha", sha,
            "--evidence", json.dumps({criterion: verification["check_results"]}),
            "--findings", json.dumps(review.get("findings", [])))
        cli("attempt", "stop", "--id", attempt)
        terminal = wait_terminal_evidence(attempt)
        integrated = cli("integrate", "--project", PID, "--task", task_id,
                         "--revision", "1")
        evidence["attempts"][task_id] = {
            "attempt_id": attempt, "account_id": account, "candidate_sha": sha,
            "submission_id": sub["submission_id"],
            "check_results": verification["check_results"],
            "verdict_id": verdict["verdict_id"],
            "staging_sha": integrated["staging_sha"],
            "worker_report_digest": digest,
            "terminal_exit_code": terminal.get("exit_code"),
            "terminal_exit_signal": terminal.get("exit_signal"),
        }
        save_evidence()
        return integrated["staging_sha"]

    # Project and canonical baseline.
    cli("project", "create", "--id", PID, "--owner", "operator",
        "--goal-rev", "G1",
        "--outcome", "A user can save two distinct notes and retrieve them after a fresh process start.",
        "--journey", "save two notes, restart the retrieval process, retrieve both distinct ids")
    ledger = write_empty_teamrun_ledger(tmp_path / "ledger.json")
    cutover_project_live(cli, PID, ledger)
    canon = data / "repos" / f"{PID}.git"
    subprocess.run(["git", "clone", str(canon), str(seed)], check=True,
                   capture_output=True)
    (seed / "README.md").write_text("# live notes rehearsal\n")
    _git(seed, "add", "README.md")
    _git(seed, "-c", "user.email=release@example.invalid",
         "-c", "user.name=release", "commit", "-qm", "base")
    base = _git(seed, "rev-parse", "HEAD").stdout.strip()
    _git(canon, "fetch", str(seed), "HEAD:refs/heads/staging")

    # Approved per-task instructions in the coordinator-owned source of truth.
    task_docs = data / "sot" / PID / "docs" / "tasks"
    task_docs.mkdir(parents=True, exist_ok=True)
    (task_docs / "t-save.md").write_text(
        "Implement only the save slice in notes.py. Provide save(text) that "
        "persists a JSON line containing a unique id and text in notes.db and "
        "returns the id. Add tests/test_save.py. Do not implement retrieval.\n")
    (task_docs / "t-get.md").write_text(
        "Implement the retrieval slice on top of the existing save feature. "
        "Provide get(note_id) returning the saved text and all_ids() returning "
        "all saved ids. Add tests/test_get.py without weakening save tests.\n")
    (task_docs / "t-blocked.md").write_text(
        "Future milestone M2 slice: design note deletion. This task is "
        "intentionally blocked on an owner product decision during the M1 "
        "release rehearsal and must not consume a worker slot.\n")

    # Catalog enrollment gives the exact production account launch metadata.
    discovery = cli("account", "discover", "--enroll", "--project", PID,
                    timeout=300)
    accounts = {r["account_id"]: cli("account", "show", "--id", r["account_id"])
                for r in cli("account", "list")}
    catalog = agent_catalog.load_catalog(data_dir=str(data))
    catalog_accounts = {}
    for aid in ("devin", "devin-kk"):
        assert accounts[aid]["enabled"] == 1, (aid, accounts.get(aid), discovery)
        cat_account = catalog.agents[aid].accounts[aid]
        catalog_accounts[aid] = cat_account
        launcher = accounts[aid]["launcher"]
        assert "--process-model in-process" in launcher, launcher
        evidence["accounts"][aid] = {
            "provider": accounts[aid]["provider"],
            "harness": accounts[aid]["harness"],
            "assurance": accounts[aid]["assurance"],
            "alias": accounts[aid]["alias"],
            "credential_ref": accounts[aid]["credential_ref"],
            "launcher": launcher,
            "catalog_home_dir": cat_account.home_dir,
            "catalog_env": dict(cat_account.env),
            "catalog_sandbox_rw_paths": list(cat_account.sandbox_rw_paths),
        }
    main_rw = {os.path.expanduser(p)
               for p in catalog_accounts["devin"].sandbox_rw_paths}
    kk_rw = {os.path.expanduser(p)
             for p in catalog_accounts["devin-kk"].sandbox_rw_paths}
    assert main_rw.isdisjoint(kk_rw), (main_rw, kk_rw)
    kk_home = os.path.realpath(os.path.expanduser(
        catalog_accounts["devin-kk"].home_dir))
    for key in ("XDG_DATA_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME"):
        value = os.path.realpath(os.path.expanduser(
            catalog_accounts["devin-kk"].env[key]))
        assert value.startswith(kk_home + os.sep), (key, value, kk_home)
    evidence["account_isolation"] = {
        "model": "same devin binary forced to --process-model in-process "
                 "with the daemon socket masked; disjoint rw account-state "
                 "leaves; devin-kk XDG roots confined below ~/.devin-kk",
        "operator_attested": True,
        "provider_verified": False,
    }

    save_argv = ["python3", "-c",
                 "import json,os,subprocess,sys,tempfile,notes; root=os.getcwd(); "
                 "assert os.path.isfile(os.path.join(root,'tests','test_save.py')); "
                 "t=subprocess.run([sys.executable,'-m','pytest','tests/test_save.py','-q'],cwd=root); "
                 "assert t.returncode==0; os.chdir(tempfile.mkdtemp()); "
                 "a=notes.save('alpha'); b=notes.save('beta'); assert a!=b; "
                 "rows=[json.loads(x) for x in open('notes.db')]; "
                 "assert [r['id'] for r in rows]==[a,b]; "
                 "assert [r['text'] for r in rows]==['alpha','beta']; "
                 "assert all(isinstance(r['id'],str) and isinstance(r['text'],str) for r in rows)"]
    get_argv = ["python3", "-c",
                "import os,subprocess,sys,tempfile,notes; root=os.getcwd(); "
                "assert os.path.isfile(os.path.join(root,'tests','test_save.py')); "
                "assert os.path.isfile(os.path.join(root,'tests','test_get.py')); "
                "t=subprocess.run([sys.executable,'-m','pytest','tests/test_save.py','tests/test_get.py','-q'],cwd=root); "
                "assert t.returncode==0; os.chdir(tempfile.mkdtemp()); "
                "a=notes.save('alpha'); b=notes.save('beta'); "
                "assert notes.get(a)=='alpha' and notes.get(b)=='beta'; "
                "assert set(notes.all_ids())=={a,b}; "
                "p=subprocess.run([sys.executable,'-c',\"import sys;sys.path.insert(0,sys.argv[3]);"
                "import notes;a,b=sys.argv[1:3];assert notes.get(a)=='alpha';"
                "assert notes.get(b)=='beta'\",a,b,root]); assert p.returncode==0"]
    journey_argv = ["python3", "-c",
                    "import os,subprocess,sys,tempfile; root=os.getcwd(); "
                    "sys.path.insert(0,root); import notes; os.chdir(tempfile.mkdtemp()); "
                    "a=notes.save('alpha'); b=notes.save('beta'); assert a!=b; "
                    "p=subprocess.run([sys.executable,'-c',\"import sys;sys.path.insert(0,sys.argv[3]);"
                    "import notes;a,b=sys.argv[1:3];assert notes.get(a)=='alpha';"
                    "assert notes.get(b)=='beta'\",a,b,root]); sys.exit(p.returncode)"]
    for cid, argv in (("save-check", save_argv), ("get-check", get_argv),
                      ("journey", journey_argv)):
        cli("check", "define", "--id", cid, "--project", PID,
            "--argv", json.dumps(argv), "--timeout", "120")
        evidence["checks"][cid] = {
            "spec": f"{cid}@1", "argv": argv, "timeout_s": 120,
            "expected_exit": 0,
        }
    save_evidence()

    # Register the contracts that can be registered before execution, then
    # give the plan critic an exact review bundle. t-get is registered only
    # after staging contains save because its contracted base SHA is that
    # staging SHA; it receives a second fresh plan review below.
    cli("task", "add", "--id", "t-save", "--project", PID,
        "--goal-rev", "G1", "--milestone-rev", "M1", "--outcome-id", "O1",
        "--role", "worker", "--backend", "local",
        "--selector", json.dumps({"mode": "exact", "id": "devin",
                                  "model": "swe-2-1-high"}),
        "--base-sha", base,
        "--allowed-paths", json.dumps(["notes.py", "tests/test_save.py"]),
        "--checks", '["save-check@1"]', "--criteria", '["AC-save"]')
    cli("task", "add", "--id", "t-blocked", "--project", PID,
        "--goal-rev", "G1", "--milestone-rev", "M2", "--outcome-id", "O1",
        "--role", "worker", "--backend", "local",
        "--selector", json.dumps({"mode": "exact", "id": "devin",
                                  "model": "swe-2-1-high"}),
        "--base-sha", base,
        "--allowed-paths", json.dumps(["notes.py"]),
        "--checks", '[]', "--criteria", '["AC-blocked"]')
    bundle = {
        "milestone": "M1", "base_sha": base,
        "ordered_tasks": ["t-save", "t-get"],
        "t-save": {
            "criterion": "AC-save", "check": "save-check@1",
            "argv": save_argv,
            "allowed_paths": ["notes.py", "tests/test_save.py"],
        },
        "t-get": {
            "criterion": "AC-get", "check": "get-check@1",
            "argv": get_argv, "depends_on": ["t-save"],
            "base": "exact staging SHA after t-save integration",
            "allowed_paths": ["notes.py", "tests/test_get.py"],
        },
        "journey_check": {"check": "journey@1", "argv": journey_argv},
        "evidence_model": "trusted behavioral checks are authoritative and also verify that the contract-required worker test files exist and pass; retrieval adequacy is proven by re-exercising save and exact-id retrieval in a fresh process",
        "blocked_control": {
            "task": "t-blocked", "milestone": "M2",
            "why": "owner decision hold must not consume a worker slot",
        },
    }
    (data / "sot" / PID / "docs" / "plan-review-bundle.json").write_text(
        json.dumps(bundle, indent=2, sort_keys=True))
    review_docs = seed / "docs"
    shutil.copytree(data / "sot" / PID / "docs", review_docs,
                    dirs_exist_ok=True)
    codex_review(
        "plan", seed,
        "Review docs/plan-review-bundle.json and docs/tasks/*.md as the exact "
        "two-stage notes release plan. Check dependency ordering, exact-ID "
        "fresh-process retrieval, per-slice check adequacy, and the deliberate "
        "M2 blocked-task control. Reply only compact one-line JSON "
        "{\"verdict\":\"PASS\",\"findings\":[],\"confirmations\":"
        "{\"dependency-order\":\"reason\",\"fresh-process-retrieval\":\"reason\","
        "\"per-slice-checks\":\"reason\",\"blocked-control\":\"reason\"}} "
        "or {\"verdict\":\"FAIL\",\"findings\":[\"...\"],\"confirmations\":{}}.",
        ".codex-personal")
    cli("plan", "approve", "--project", PID, "--milestone-rev", "M1")
    decision = cli("decision", "ask", "--project", PID, "--class", "design_flaw",
                   "--owner", "operator", "--task", "t-blocked",
                   "--retain-execution")
    held = cli("run", "status", "--project", PID)
    blocked_row = [t for t in held["tasks"] if t["task_id"] == "t-blocked"]
    assert blocked_row and blocked_row[0]["status"] == "waiting", blocked_row
    evidence["blocked_task"] = {
        "task_id": "t-blocked", "decision_id": decision["question_id"],
        "status_before_independent_work": blocked_row[0]["status"],
    }
    save_evidence()
    sha1 = run_worker("t-save", "devin", "AC-save", ".codex-work")

    # Worker 2 starts only after save is integrated into staging.
    (task_docs / "t-get.md").write_text((task_docs / "t-get.md").read_text())
    cli("task", "add", "--id", "t-get", "--project", PID,
        "--goal-rev", "G1", "--milestone-rev", "M1", "--outcome-id", "O1",
        "--role", "worker", "--backend", "local",
        "--selector", json.dumps({"mode": "exact", "id": "devin-kk",
                                  "model": "swe-2-1-high"}),
        "--base-sha", sha1,
        "--allowed-paths", json.dumps(["notes.py", "tests/test_get.py"]),
        "--checks", '["get-check@1"]', "--criteria", '["AC-get"]',
        "--dependencies", '["t-save"]')
    bundle["t-get"]["base"] = sha1
    (data / "sot" / PID / "docs" / "plan-review-t-get.json").write_text(
        json.dumps(bundle, indent=2, sort_keys=True))
    get_review = tmp_path / "plan-review-t-get"
    get_review.mkdir()
    _git(get_review, "init", "-q")
    _git(get_review, "fetch", str(canon), "refs/heads/staging")
    _git(get_review, "checkout", "-q", "FETCH_HEAD")
    shutil.copytree(data / "sot" / PID / "docs", get_review / "docs",
                    dirs_exist_ok=True)
    codex_review(
        "plan-t-get", get_review,
        "Review docs/plan-review-t-get.json and docs/tasks/t-get.md as the "
        "exact retrieval-slice contract now that its base is the integrated "
        "save staging SHA. Reply only compact one-line JSON "
        "{\"verdict\":\"PASS\",\"findings\":[],\"confirmations\":"
        "{\"AC-get-contract\":\"reason\",\"exact-base\":\"reason\"}} "
        "or {\"verdict\":\"FAIL\",\"findings\":[\"...\"],\"confirmations\":{}}.",
        ".codex-personal")
    cli("plan", "approve", "--project", PID, "--milestone-rev", "M1")
    sha2 = run_worker("t-get", "devin-kk", "AC-get", ".codex-vss")

    # Exact-SHA trusted journey evidence, then a fresh Codex milestone review
    # that receives that evidence instead of trying to execute writes itself.
    journey_result = cli("check", "run", "--spec", "journey@1",
                         "--project", PID, "--sha", sha2, timeout=180)
    assert journey_result["exit_status"] == 0, journey_result
    result_id = journey_result["result_id"]
    review_checkout(
        "milestone", sha2, None,
        "Review only the final integrated notes tree in this checkout. "
        "Verify save and retrieval are both present, scoped, coherent and safe. "
        f"The coordinator's trusted verifier already ran the complete "
        f"fresh-process journey on exact SHA {sha2}; passing result id: "
        f"{result_id}. Do not rerun it or treat this read-only review "
        "environment's inability to execute writes as a defect. Reply only "
        "compact one-line JSON {\"verdict\":\"PASS\",\"findings\":[],"
        "\"confirmations\":{\"journey\":\"result-id: reason\",\"AC-save\":\"reason\","
        "\"AC-get\":\"reason\"}} or {\"verdict\":\"FAIL\",\"findings\":[\"...\"],"
        "\"confirmations\":{}}.",
        ".codex-personal")
    milestone_verdict = cli(
        "gate", "verdict", "--review-job", "live-review-milestone",
        "--gate", "milestone", "--project", PID, "--subject", "M1",
        "--criteria-rev", "M1", "--verdict", "PASS", "--candidate-sha", sha2,
        "--evidence", json.dumps({"journey": [result_id],
                                  "AC-save": [result_id],
                                  "AC-get": [result_id]}))

    # Negative control: with both task slices approved and staged, a failing
    # integrated journey must hold publication and leave accepted absent.
    negative_argv = ["python3", "-c", "import sys; sys.exit(1)"]
    cli("check", "define", "--id", "journey-negative", "--project", PID,
        "--argv", json.dumps(negative_argv), "--timeout", "30")
    evidence["checks"]["journey-negative"] = {
        "spec": "journey-negative@1", "argv": negative_argv,
        "timeout_s": 30, "expected_exit": 0,
    }
    negative_run = cli("check", "run", "--spec", "journey-negative@1",
                       "--project", PID, "--sha", sha2, timeout=90)
    assert negative_run["exit_status"] == 1, negative_run
    negative_accept = cli_raw("milestone", "accept", "--project", PID,
                              "--milestone-rev", "M1",
                              "--journey-check", "journey-negative@1",
                              "--by", "pm", timeout=180)
    assert negative_accept.returncode != 0, (
        negative_accept.stdout + negative_accept.stderr)
    assert "journey failed" in (
        negative_accept.stdout + negative_accept.stderr)
    absent = _git(canon, "rev-parse", "--verify", "refs/heads/accepted",
                  check=False)
    assert absent.returncode != 0, absent.stdout
    evidence["negative_control"] = {
        "check_result": negative_run["result_id"],
        "exit_status": negative_run["exit_status"],
        "accept_returncode": negative_accept.returncode,
        "accepted_ref_absent": True,
    }
    save_evidence()

    accepted = cli("milestone", "accept", "--project", PID,
                   "--milestone-rev", "M1", "--journey-check", "journey@1",
                   "--by", "pm", timeout=180)
    published = _git(canon, "rev-parse", "refs/heads/accepted").stdout.strip()
    assert published == sha2

    backup_dir = evidence_dir / "backup"
    cli("backup", "--dest", str(backup_dir))
    backup_ok, backup_reason, _backup_mtime = promotion.validate_backup(
        str(backup_dir), str(data))
    assert backup_ok, backup_reason
    restored_data = evidence_dir / "restored-data"
    cli("restore", "--from", str(backup_dir), data_dir=restored_data)
    restored_journey = cli("check", "run", "--spec", "journey@1",
                           "--project", PID, "--sha", sha2, timeout=180,
                           data_dir=restored_data)
    assert restored_journey["exit_status"] == 0, restored_journey
    evidence["milestone"] = {
        "verdict_id": milestone_verdict["verdict_id"],
        "accept_intent": accepted["intent_id"],
        "published_sha": published,
        "journey_result": result_id,
        "backup_dir": str(backup_dir),
        "backup_validation": backup_reason,
        "restored_journey_result": restored_journey["result_id"],
    }
    final_status = cli("run", "status", "--project", PID)
    blocked_final = [t for t in final_status["tasks"]
                     if t["task_id"] == "t-blocked"]
    assert blocked_final and blocked_final[0]["status"] == "waiting"
    evidence["blocked_task"]["status_after_independent_work"] = (
        blocked_final[0]["status"])
    evidence["final_receipt_summary"] = {
        "demonstrated_outcome": (
            "two distinct notes saved and retrieved in a fresh process"),
        "exact_published_sha": published,
        "check_commands": {k: v["argv"] for k, v in evidence["checks"].items()},
        "accounts": {k: {"alias": v["alias"], "assurance": v["assurance"]}
                     for k, v in evidence["accounts"].items()},
        "review_verdicts": {k: v["verdict"]
                            for k, v in evidence["reviews"].items()},
        "review_findings": {k: v["findings"]
                            for k, v in evidence["reviews"].items()},
        "promotion_record": {"intent_id": accepted["intent_id"],
                             "target_ref": "refs/heads/accepted",
                             "new_sha": published},
        "remaining_gaps": evidence["gaps"],
    }
    save_receipt("final")
    save_evidence()
    assert (evidence_dir.stat().st_mode & 0o777) == 0o700
    assert ((evidence_dir / "release-evidence.json").stat().st_mode
            & 0o777) == 0o600
    print(f"live release evidence: {evidence_dir / 'release-evidence.json'}")
