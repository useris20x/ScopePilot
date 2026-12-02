# M21-D1 evidence — AC-D1-F7, AC-D1-F9, AC-D1-A1

This file is the non-log evidence package requested by M20 critic assumption A1.
It uses only the team-run ledger, architect decisions, the M20 lead report and the
round-4 critic report. No worker logs, credential files or auth homes were opened.

## F9 terminal-evidence contract applied from the M21 task brief

A value observed while the child process is still running is a **provisional live
observation**, not a terminal diagnostic. The coordinator preserves it in the
`attempt.ended` event as `provisional_diagnostics`, but it is not written to the
terminal `attempts` columns. Once reconcile observes that the process has ended,
it fills the NULL terminal fields from final runner evidence. Values recorded
after the process had already ended are terminal known final values and reconcile
never overwrites them.

## AC → implementation → test map

- **AC-D1-F7** — `scopepilot/autopilot.py::_attempt_diagnostics` now carries
  runner `unknown_reasons` through to terminal evidence and refuses to derive
  `log_bytes` or `last_output_at` from partial tail text when the runner says
  the underlying log evidence is unavailable. Tests:
  `tests/test_m21_d1.py::test_ac_d1_f7_unit_unavailable_log_blocks_tail_byte_derivation`
  and
  `tests/test_m21_d1.py::test_ac_d1_f7_integration_autopilot_persists_unavailable_log_as_null`.
- **AC-D1-F9** — `scopepilot/scheduler.py::_attempt_end_diagnostics` labels
  runner values observed while the process is still running as
  `provisional_diagnostics`; `record_attempt_end` keeps those keys out of the
  terminal columns, records the provisional values only in the event payload,
  and reconciliation later fills final values without overwriting terminal
  values that were known final. Tests:
  `tests/test_m21_d1.py::test_ac_d1_f9_unit_running_runner_stats_are_provisional_not_terminal`,
  `tests/test_m21_d1.py::test_ac_d1_f9_integration_provisional_stop_then_final_reconcile`,
  and
  `tests/test_m21_d1.py::test_ac_d1_f9_integration_acpx_cli_stop_provisional_then_final`.
- **AC-D1-A1** — the embedded JSON package below contains the relevant ledger
  task registrations, account/model routing, ownership declarations, review
  dispositions, decision excerpts, final verification and final critic-round
  metadata. Tests:
  `tests/test_m21_d1.py::test_ac_d1_a1_unit_evidence_package_contains_nonlog_process_records`
  and
  `tests/test_m21_d1.py::test_ac_d1_a1_integration_evidence_package_crosschecks_repo_and_terminal_values`.

## Verification results and legacy-test conflict

Checks run in this workspace:

- `PATH=/home/andrius/miniconda3/bin:$PATH python3 -m pytest tests/test_m21_d1.py -m "not live" -q -x` — **7 passed**.
- `PATH=/home/andrius/miniconda3/bin:$PATH python3 -m pytest tests/test_m20_integration.py tests/test_m20_fx2.py -m "not live" -q` — **21 passed**.
- `PATH=/home/andrius/miniconda3/bin:$PATH python3 -m pytest tests/test_m3_tick.py tests/test_m2_failover.py tests/test_m2_integration.py -m "not live" -q` — **42 passed**.
- `PATH=/home/andrius/miniconda3/bin:$PATH python3 -m pytest tests/test_m20_fx5.py tests/test_m20_fx4a.py tests/test_m20_fx4b.py tests/test_m20_fx1.py tests/test_m20_d1lib.py -m "not live" -q` — **27 passed, 3 failed**.

The three failures are the old round-4 expectations that live log observations
must be persisted as terminal values: `tests/test_m20_fx5.py::test_ac_d1_f3_r3_integration_running_stop_revoke_handoff_and_backfill`,
`tests/test_m20_fx5.py::test_ac_d1_f3_r3_integration_acpx_cli_stop_and_reconcile_backfill`,
and `tests/test_m20_fx4b.py::test_ac_d1_f3_r2_running_acpx_exposes_logs_without_inventing_exit`.
They conflict with the F9 correction approved for M21: live observations are
provisional and cannot be shown as final terminal byte counts. Those files are
outside this worker's owned scope and were not edited.

## Independent verification recipe (no logs)

1. Open the embedded JSON package below.
2. Compare `tasks[]`, `final_critic_round` and `final_source` with
   `/home/andrius/.local/state/cli-team/scopepilot/ledger.json` using the task
   names and record keys embedded there. Do not open any `attempt-*.log` file;
   those paths are deliberately not part of this package.
3. Compare decision excerpts with the same IDs in
   `/home/andrius/.local/state/cli-team/scopepilot/DECISIONS.md`.
4. Verify the stable report digests:
   - M20 lead report SHA-256: `6e14c74f38b636bac85ff33bb74ff933d9da659fbcbe864e163012478068ca3a`
   - M20 round-4 critic report SHA-256: `65bca4c6e2241bd5386b51da099ae41cfd7a59d2f812fb062fca2eed11135a0d`
5. Verify the source object in git:
   `git cat-file -e 73ca2348864af2986e161d241c6bc20cf30b2a0a^{commit}`.

The ledger and decision-file hashes inside the JSON are explicitly marked
provisional because those files are live project state. The embedded historical
records are the evidence; the live files can be re-queried for corroboration.

## Embedded non-log evidence package

```json
{
  "decisions": [
    {
      "excerpt": "## D-208 \u2014 2026-12-01 16:50 \u2014 owner approves the process improvements, built into ScopePilot\nOwner: \"Ok, make improvement on development. Also it should be included into scopepilot.\" (reply to the architect's 6-point list, which named item 3 as needing the owner's OK).\n(1) Tier A briefs start with a threat checklist (architect/threat-checklist.md); workers map every item; known bug classes recorded as global ctx lessons. (2) Security areas get their own small milestones from M19 on. (3) Lead fallback: while every Codex account is capped (CLI evidence), leads may run on Devin swe-2-1-high (free only; team-run LEAD_AGENTS devin -> swe-2-1-high, backup team-run.bak-2026-12-01-devinlead). (4) Briefs carry pre-ruled \"if finding X -> do Y\" lines so a lead continues without exiting. (5) Death diagnostics and false-quota fix: built into ScopePilot (M20); the team-run copy is backlog. (6) Live smoke right after the first commit of any milestone that changes launch code.\nScopePilot milestone M20 builds (1), (3) and (5) into the product: threat checklist gate, lessons in task packets, role fallback selectors, attempt death diagnostics.",
      "id": "D-208",
      "source": "/home/andrius/.local/state/cli-team/scopepilot/DECISIONS.md"
    },
    {
      "excerpt": "## D-211 \u2014 2026-12-01 17:25 \u2014 owner: use Antigravity workers, including the Claude model\nOwner: \"Do not forget about antigravity workers or claude model in it\". Worker routing for M19, M20 and later: Antigravity (`--agent agy`, the team-run pool picks the account) is a first-class worker alongside Devin. `claude-opus-4-6-thinking` for complex and tier A worker tasks (security, sandbox, process, concurrency); `gemini-3.8-flash-high/medium` for routine tier B/C. Use agy whenever the Devin slots are held (the free/Go pool cap is 2 agy sessions). Agy is never a lead or a critic; critics stay Codex terra or Go.",
      "id": "D-211",
      "source": "/home/andrius/.local/state/cli-team/scopepilot/DECISIONS.md"
    },
    {
      "excerpt": "## D-216 \u2014 2026-12-01 18:55 \u2014 Antigravity model table was stale; M20 extra lead attempt\n- All three agy worker attempts this evening (M20-FX1/2/3 attempt 1) exited 1 at once: `invalid model selection ... claude-opus-4-6-thinking / gemini-3.8-flash-high is not recognized`. agy 1.5.21 now serves only gemini-4-hydrogen-{low,medium,high,xhigh} (`agy models`, same on useris20x, andrius.daranda, studio.bars2). This is a routing/infrastructure loss.\n- team-run hotfix: the agy model set is replaced by the four Hydrogen ids (backup team-run.bak-2026-12-01-agymodels, diff architect/hotfix-2026-12-01-agymodels.diff). Probe `agy --model gemini-4-hydrogen-medium --print` \u2192 OK. test_team_run.py: 31 passed, 1 failed; that failure (test_never_run_task_reassigns...) fails identically on the backup, so it is pre-existing and not caused by this hotfix.\n- agy-sentiqra is signed out (\"Please sign in to view available models\"): blocked. It needs an interactive login by the owner.\n- Routing now: complex/tier A agy work \u2192 gemini-4-hydrogen-xhigh; routine \u2192 -high; trivial \u2192 -medium. Claude Opus via agy is no longer offered.\n- M20-FX2 gets one extra attempt (attempt 1 was this loss). M20 gets one extra lead attempt (directive 2026-11-27: at most 2 per lead) because the cycle was lost to the stale table, not to the lead.\n- Backlog M21: ScopePilot's catalog must take each agent's model list from the CLI (`agy models`) as a preflight, so a renamed model is caught before dispatch.",
      "id": "D-216",
      "source": "/home/andrius/.local/state/cli-team/scopepilot/DECISIONS.md"
    },
    {
      "excerpt": "## D-219 \u2014 2026-12-01 19:40 \u2014 M20-FX1 last attempt; M20 last lead attempt\n- FX1 attempt 3 (agy Hydrogen) was rightly rejected: `classify_failure(..., exit_code=None)` still returns incorrect_result/auth from text. Granted FX1 its second and final extra attempt (limit reached after this). FX1 may also own tests/test_m2_integration.py (line ~222 calls without an exit code; give it a known non-zero exit).\n- FX2 attempt 3 and FX3 attempt 2 are needs_review (agy). FX2 touched cli.py and autopilot.py outside its original ownership; this was authorized by D-216 (entry-point wiring). Scope evidence: D-216/D-219.\n- M20 lead: second and final extra attempt. It exited again instead of waiting; the correction now says so explicitly. If FX1 fails again, no more attempts: the lead reports the remaining F1 gap and the architect moves it to M21 or cuts scope (no owner question needed; it is not a design flaw).",
      "id": "D-219",
      "source": "/home/andrius/.local/state/cli-team/scopepilot/DECISIONS.md"
    },
    {
      "excerpt": "## D-221 \u2014 2026-12-01 21:20 \u2014 M20 final AC-D1 cycle (F3, F6)\nM20 at ccded68: verify --required passed (1626). Critic round 2: F1, F2, F4 and F5 resolved; F3 and F6 (P2, AC-D1) and A1 are open. These are code gaps, not a design flaw, so no owner question. Decisions:\n- Authorized one final correction cycle: new tasks M20-FX4A (F6: keep \"log unavailable\" distinct from \"known empty\"; signal + unavailable \u2192 unknown, not killed), then M20-FX4B (F3: real CLI stop, revoke and handoff paths record what is known; a cancelled Acpx run keeps a non-negative exit). They share runners.py, so they run one after the other. The lead's draft packets are approved.\n- M20-CRITIC raised to 3 attempts (the 1st of at most 3 extra critic rounds).\n- A1 is resolved by the architect: the split, ownership and scope evidence are in the lead report and D-216/D-219; the round-3 critic gets that section.\n- The lead's test-only compatibility edits (tests/test_m2_outputs.py, tests/test_m3_tick.py: explicit known non-zero exits required by the F1 rule) are accepted as test fixture updates, no production code. Disclosed; round 3 reviews them.\n- If round 3 still leaves a P2 open, the gap moves to M21 and M20 is accepted on its other ACs. No further M20 cycle.",
      "id": "D-221",
      "source": "/home/andrius/.local/state/cli-team/scopepilot/DECISIONS.md"
    },
    {
      "excerpt": "## D-223 \u2014 2026-12-01 22:10 \u2014 M20 round 3: one more short cycle (overrides D-221's \"no further cycle\")\nAt 97340d8 verify --required passed (1635). Critic round 3 resolved F1, F2, F4, F5, F6 and A1. F3, F7 and F8 are open (P2, AC-D1). Code gaps, not a design flaw. The lead is warm and two of the fixes are a few lines, so one more cycle is cheaper than moving the work to M21. This is the 2nd of at most 3 extra critic rounds (M20-CRITIC raised to 4). Architect rulings that fix the target:\n- F7: missing or unstatable output files \u2192 `log_bytes = None` with reason `log_unavailable`. If one of two files is missing, the total is None (never a partial sum).\n- F8: a log is \"empty\" only when its length is 0. Whitespace-only is non-empty \u2192 signal + whitespace is not `killed` (it becomes `unknown`). Fix the FX4A test expectation.\n- F3: when stop, revoke or handoff writes the terminal record while the process still runs, the unknown fields are NULL with reason `running_at_terminal_record`. The next reconcile or collect that sees the process end fills those NULL fields only (never overwrites), with an event. Tests: stop a fake running process \u2192 NULLs + reason; it exits later \u2192 the fields are filled; known values are never overwritten.\n- If round 4 still leaves a P2, AC-D1's remainder moves to M21 (M21 branches from impl/M20); no further M20 cycle, firm.",
      "id": "D-223",
      "source": "/home/andrius/.local/state/cli-team/scopepilot/DECISIONS.md"
    },
    {
      "excerpt": "## D-226 \u2014 2026-12-01 22:45 \u2014 M20 closed without acceptance; AC-D1 remainder carried to M21\nM20 round 4 (attempt-4.report.json) still has P2 F7 and F9 and assumption A1 open, all on AC-D1; verify --required passed at 73ca234 (1642). Under D-223 there is no further M20 cycle. M20 is not accepted (open P2s block acceptance) and impl/M20 is not pushed. M21 branches from impl/M20 73ca234 and takes F7, F9 and A1 as binding ACs. Accepting M21 accepts the M20 content it builds on. This is a scope move, not a waiver.",
      "id": "D-226",
      "source": "/home/andrius/.local/state/cli-team/scopepilot/DECISIONS.md"
    }
  ],
  "final_critic_round": {
    "critic_account": "codex-vss",
    "critic_attempt": 4,
    "critic_task": "M20-CRITIC",
    "lead_adjudication": "lead inspected round-4 critic report attempt-4; verdict changes_required; F3/F8 resolved, F7/F9/A1 unresolved; D-223 says remaining P2s carry to M21 and no further M20 cycle; no post-critic source commits made",
    "passed": false,
    "report_file_sha256": "65bca4c6e2241bd5386b51da099ae41cfd7a59d2f812fb062fca2eed11135a0d",
    "reviewer_agent": "codex",
    "reviewer_model": "gpt-6.1-terra",
    "source_fingerprint": "0906fdb00e3be736d91799b4f0c5eecf09d7822d73ea0a9ebe35107c848cb06c",
    "subject_attempt": 5,
    "task": "M20",
    "ts": "2026-12-01T22:34:43+0200",
    "unresolved": [
      "F7",
      "F9",
      "A1"
    ]
  },
  "final_source": {
    "branch": "impl/M20",
    "fingerprint": "0906fdb00e3be736d91799b4f0c5eecf09d7822d73ea0a9ebe35107c848cb06c",
    "head": "73ca2348864af2986e161d241c6bc20cf30b2a0a",
    "inventory_file": "/home/andrius/.local/state/cli-team/scopepilot/snapshots/0906fdb00e3be736d91799b4f0c5eecf09d7822d73ea0a9ebe35107c848cb06c.json",
    "required_verification": {
      "cmd": [
        "python3",
        "-m",
        "pytest",
        "tests/",
        "-m",
        "not live",
        "-q",
        "-x"
      ],
      "covers_required": true,
      "ended": "2026-12-01T22:32:39+0200",
      "passed": true,
      "started": "2026-12-01T22:29:48+0200",
      "summary": "1642 passed, 3 deselected",
      "terminal_status": "final"
    }
  },
  "generated_at": "2026-12-01T21:02:25+00:00",
  "lead_authorship_caveat": {
    "evidence": "M20 lead report, Worker/authorship and ledger caveats: lead made compatibility-only test edits; no production implementation was lead-authored.",
    "production_code_authored": false,
    "test_compatibility_edits": [
      "tests/test_m20_fx4b.py",
      "tests/test_m20_d1lib.py",
      "tests/test_m2_outputs.py",
      "tests/test_m3_tick.py"
    ]
  },
  "package_id": "m20-ac-d1-a1-nonlog-evidence",
  "provisional_observations": [
    {
      "reason": "ledger.json is live mutable coordinator state; use the embedded task/critique/verification records for the stable historical evidence and re-query the path for current independently checkable records.",
      "status": "provisional",
      "subject": "ledger.json sha256"
    },
    {
      "reason": "DECISIONS.md is append-only project state that later milestones may extend; the embedded decision excerpts are the stable evidence for this package.",
      "status": "provisional",
      "subject": "DECISIONS.md sha256"
    }
  ],
  "schema_version": 1,
  "sources": [
    {
      "kind": "ledger",
      "mutable_append_only": true,
      "path": "/home/andrius/.local/state/cli-team/scopepilot/ledger.json",
      "sha256_at_packaging": "172c80ecf4f26967944efdad843429b00e08ddf1a580d198a1d0ef0c21e9681f"
    },
    {
      "kind": "decisions",
      "mutable_append_only": true,
      "path": "/home/andrius/.local/state/cli-team/scopepilot/DECISIONS.md",
      "sha256_at_packaging": "17a923a02b07d3169818cbe12691a241734d2c73f6c8e0473ac2d0655189eafa"
    },
    {
      "kind": "lead_report",
      "path": "/home/andrius/.local/state/cli-team/scopepilot/architect/M20-lead-report.md",
      "sha256": "6e14c74f38b636bac85ff33bb74ff933d9da659fbcbe864e163012478068ca3a"
    },
    {
      "kind": "critic_report",
      "path": "/home/andrius/.local/state/cli-team/scopepilot/tasks/M20-CRITIC/attempt-4.report.json",
      "sha256": "65bca4c6e2241bd5386b51da099ae41cfd7a59d2f812fb062fca2eed11135a0d"
    }
  ],
  "tasks": [
    {
      "agent": "devin",
      "attempts": [
        {
          "account": null,
          "agent": "devin",
          "ended": "2026-12-01T18:14:18+0200",
          "error_class": "incorrect_result",
          "exit": 0,
          "model": "swe-2-1-high",
          "n": 1,
          "started": "2026-12-01T16:45:24+0200",
          "status": "needs_review"
        },
        {
          "account": "codex-personal",
          "agent": "codex",
          "ended": "2026-12-01T18:33:41+0200",
          "error_class": "other",
          "exit": 0,
          "model": "gpt-6.1-terra",
          "n": 2,
          "started": "2026-12-01T18:17:50+0200",
          "status": "needs_review"
        },
        {
          "account": "codex-personal",
          "agent": "codex",
          "ended": "2026-12-01T19:07:19+0200",
          "error_class": "other",
          "exit": 0,
          "model": "gpt-6.1-terra",
          "n": 3,
          "started": "2026-12-01T18:36:41+0200",
          "status": "needs_review"
        },
        {
          "account": "codex-personal",
          "agent": "codex",
          "ended": "2026-12-01T20:25:11+0200",
          "error_class": "quota",
          "exit": 1,
          "model": "gpt-6.1-terra",
          "n": 4,
          "started": "2026-12-01T19:08:42+0200",
          "status": "quota"
        },
        {
          "account": null,
          "agent": "devin",
          "ended": "2026-12-01T22:35:38+0200",
          "exit": 0,
          "model": "swe-2-1-high",
          "n": 5,
          "started": "2026-12-01T20:25:11+0200",
          "status": "needs_review"
        }
      ],
      "created": "2026-12-01T16:45:24+0200",
      "kind": "lead",
      "model": "swe-2-1-high",
      "owns": [],
      "prompt_file": "/home/andrius/.local/state/cli-team/scopepilot/tasks/M20/prompt.md",
      "rationale": "architect-assigned milestone; non-Devin lead: owner 2026-12-01 16:50: Devin lead while Codex is capped; 16:04 team-run refused: no available account in pool 'codex'",
      "reviews": [
        {
          "attempt": 1,
          "by": "architect",
          "decision": "reject",
          "error_class": "incorrect_result",
          "evidence": "D-214: milestone critic changes_required F1-F5 (P2)",
          "ts": "2026-12-01T18:17:11+0200"
        },
        {
          "attempt": 2,
          "by": "architect",
          "decision": "reject",
          "error_class": "other",
          "evidence": "D-216 stale agy model table; F1-F5 unfixed",
          "ts": "2026-12-01T18:36:40+0200"
        },
        {
          "attempt": 3,
          "by": "architect",
          "decision": "reject",
          "error_class": "other",
          "evidence": "D-219 blocked on FX1 budget",
          "ts": "2026-12-01T19:08:41+0200"
        }
      ],
      "status": "needs_review",
      "task": "M20",
      "team": "M20",
      "workspace": "/home/andrius/Projects/wt-scopepilot-M20"
    },
    {
      "agent": "devin",
      "attempts": [
        {
          "account": null,
          "agent": "devin",
          "ended": "2026-12-01T17:07:21+0200",
          "exit": 0,
          "model": "swe-2-1-high",
          "n": 1,
          "started": "2026-12-01T16:54:46+0200",
          "status": "needs_review"
        }
      ],
      "created": "2026-12-01T16:54:43+0200",
      "kind": "worker",
      "model": "swe-2-1-high",
      "owns": [
        "scopepilot/db.py",
        "tests/test_m9k_migrations.py",
        "tests/test_m20_schema.py"
      ],
      "prompt_file": "/home/andrius/.local/state/cli-team/scopepilot/tasks/M20-SCHEMA/prompt.md",
      "rationale": "schema foundation must land before parallel M20 feature workers; free Devin high model",
      "review_of": null,
      "reviews": [],
      "status": "needs_review",
      "task": "M20-SCHEMA",
      "team": "M20",
      "tier": "A",
      "workspace": "/home/andrius/Projects/wt-scopepilot-M20-schema"
    },
    {
      "agent": "devin",
      "attempts": [
        {
          "account": null,
          "agent": "devin",
          "ended": "2026-12-01T17:43:25+0200",
          "exit": 0,
          "model": "swe-2-1-high",
          "n": 1,
          "started": "2026-12-01T17:26:42+0200",
          "status": "needs_review"
        }
      ],
      "created": "2026-12-01T17:09:33+0200",
      "kind": "worker",
      "model": "swe-2-1-high",
      "owns": [
        "scopepilot/threats.md",
        "scopepilot/threats.py",
        "scopepilot/contracts.py",
        "scopepilot/schemas/worker_report.schema.json",
        "pyproject.toml",
        "tests/test_m20_t1lib.py"
      ],
      "prompt_file": "/home/andrius/.local/state/cli-team/scopepilot/tasks/M20-T1LIB/prompt.md",
      "rationale": "tier-A threat contract library; disjoint foundation worker",
      "review_of": null,
      "reviews": [],
      "status": "needs_review",
      "task": "M20-T1LIB",
      "team": "M20",
      "tier": "A",
      "workspace": "/home/andrius/Projects/wt-scopepilot-M20-t1lib"
    },
    {
      "agent": "devin-kk",
      "attempts": [
        {
          "account": null,
          "agent": "devin-kk",
          "ended": "2026-12-01T17:35:06+0200",
          "exit": 0,
          "model": "swe-2-1-high",
          "n": 1,
          "started": "2026-12-01T17:25:22+0200",
          "status": "needs_review"
        }
      ],
      "created": "2026-12-01T17:09:33+0200",
      "kind": "worker",
      "model": "swe-2-1-high",
      "owns": [
        "scopepilot/lessons.py",
        "tests/test_m20_l1lib.py"
      ],
      "prompt_file": "/home/andrius/.local/state/cli-team/scopepilot/tasks/M20-L1LIB/prompt.md",
      "rationale": "small lesson store helper; disjoint foundation worker",
      "review_of": null,
      "reviews": [],
      "status": "needs_review",
      "task": "M20-L1LIB",
      "team": "M20",
      "tier": "B",
      "workspace": "/home/andrius/Projects/wt-scopepilot-M20-l1lib"
    },
    {
      "agent": "devin-kk",
      "attempts": [],
      "created": "2026-12-01T17:09:33+0200",
      "kind": "worker",
      "model": "swe-2-1-high",
      "owns": [
        "scopepilot/outputs.py",
        "scopepilot/runners.py",
        "tests/test_m20_d1lib.py"
      ],
      "prompt_file": "/home/andrius/.local/state/cli-team/scopepilot/tasks/M20-D1LIB/prompt.md",
      "rationale": "death classification and runner metadata helper; disjoint foundation worker",
      "review_of": null,
      "reviews": [],
      "status": "pending",
      "task": "M20-D1LIB",
      "team": "M20",
      "tier": "B",
      "workspace": "/home/andrius/Projects/wt-scopepilot-M20-d1lib"
    },
    {
      "agent": "devin",
      "attempts": [],
      "created": "2026-12-01T17:09:33+0200",
      "kind": "worker",
      "model": "swe-2-1-high",
      "owns": [
        "scopepilot/policy.py",
        "scopepilot/accounts.py",
        "tests/test_m20_f1lib.py"
      ],
      "prompt_file": "/home/andrius/.local/state/cli-team/scopepilot/tasks/M20-F1LIB/prompt.md",
      "rationale": "tier-A routing fallback validation and quota evidence helper; disjoint foundation worker",
      "review_of": null,
      "reviews": [],
      "status": "pending",
      "task": "M20-F1LIB",
      "team": "M20",
      "tier": "A",
      "workspace": "/home/andrius/Projects/wt-scopepilot-M20-f1lib"
    },
    {
      "agent": "agy",
      "attempts": [
        {
          "account": "agy-andrius.daranda",
          "agent": "agy",
          "ended": "2026-12-01T18:19:27+0200",
          "exit": 1,
          "model": "gemini-3.8-flash-high",
          "n": 1,
          "started": "2026-12-01T18:19:18+0200",
          "status": "failed"
        },
        {
          "account": null,
          "agent": "copilot",
          "ended": "2026-12-01T18:23:24+0200",
          "error_class": "incorrect_result",
          "exit": 0,
          "model": "auto",
          "n": 2,
          "started": "2026-12-01T18:19:57+0200",
          "status": "needs_review"
        },
        {
          "account": "agy-studio.bars2",
          "agent": "agy",
          "ended": "2026-12-01T19:04:12+0200",
          "error_class": "incorrect_result",
          "exit": 0,
          "model": "gemini-4-hydrogen-high",
          "n": 3,
          "started": "2026-12-01T18:54:19+0200",
          "status": "needs_review"
        },
        {
          "account": "agy-useris20x",
          "agent": "agy",
          "ended": "2026-12-01T19:18:58+0200",
          "error_class": "incorrect_result",
          "exit": 0,
          "model": "gemini-4-hydrogen-high",
          "n": 4,
          "started": "2026-12-01T19:09:20+0200",
          "status": "needs_review"
        }
      ],
      "created": "2026-12-01T18:18:53+0200",
      "kind": "worker",
      "model": "gemini-3.8-flash-high",
      "owns": [
        "scopepilot/outputs.py",
        "scopepilot/runners.py",
        "tests/test_m20_fx1.py"
      ],
      "prompt_file": "/home/andrius/.local/state/cli-team/scopepilot/tasks/M20-FX1/prompt.md",
      "rationale": "D-211 free Antigravity for focused runner and classification correction while Devin capacity constrained",
      "review_of": null,
      "reviews": [
        {
          "attempt": 2,
          "by": "team_lead",
          "decision": "reject",
          "error_class": "incorrect_result",
          "evidence": "D-214 F1 and F2 explicitly require unknown classification for unknown exit and missing log; tests/test_m20_fx1.py asserts incorrect_result instead, and outputs.py still falls through to incorrect_result. No cooldown alone is insufficient.",
          "ts": "2026-12-01T18:24:26+0200"
        },
        {
          "attempt": 3,
          "by": "team_lead",
          "decision": "reject",
          "error_class": "incorrect_result",
          "evidence": "D-216 requires classify_failure to return unknown for exit_code None. With a malformed result, ordinary nonempty log and exit_code=None the function returns incorrect_result; with authentication failed it returns auth. Tests only cover quota-shaped text. Add cases for ordinary/auth logs and preserve explicit signal-killed behavior.",
          "ts": "2026-12-01T19:05:00+0200"
        },
        {
          "attempt": 4,
          "by": "team_lead",
          "decision": "reject",
          "error_class": "incorrect_result",
          "evidence": "D-219 requires full non-live suite and relevant legacy failures addressed. Focused PATH=/home/andrius/miniconda3/bin:$PATH python3 -m pytest tests/test_m20_fx1.py tests/test_m2_outputs.py tests/test_m2_integration.py -m \"not live\" -q -x fails tests/test_m2_outputs.py:398: expected quota without known nonzero exit; this and other legacy cases must be updated for the new contract. 54 passed, 1 failed. Final authorized attempt exhausted.",
          "ts": "2026-12-01T19:19:24+0200"
        },
        {
          "attempt": 4,
          "by": "team_lead",
          "decision": "reject",
          "error_class": null,
          "evidence": "D-221 final cycle: worker diff is committed in ccded68 and reviewed at milestone level; close residual worker ownership so the authorized FX4 correction can edit shared files. Formal task acceptance remains unavailable in this legacy ledger without per-task critics.",
          "ts": "2026-12-01T21:16:47+0200"
        }
      ],
      "status": "closed",
      "task": "M20-FX1",
      "team": "M20",
      "tier": "B",
      "workspace": "/home/andrius/Projects/wt-scopepilot-M20"
    },
    {
      "agent": "agy",
      "attempts": [
        {
          "account": "agy-useris20x",
          "agent": "agy",
          "ended": "2026-12-01T18:19:06+0200",
          "exit": 1,
          "model": "claude-opus-4-6-thinking",
          "n": 1,
          "started": "2026-12-01T18:19:01+0200",
          "status": "failed"
        },
        {
          "account": null,
          "agent": "copilot",
          "ended": "2026-12-01T18:32:55+0200",
          "error_class": "incorrect_result",
          "exit": 0,
          "model": "auto",
          "n": 2,
          "started": "2026-12-01T18:23:29+0200",
          "status": "needs_review"
        },
        {
          "account": "agy-useris20x",
          "agent": "agy",
          "ended": "2026-12-01T18:51:06+0200",
          "exit": 0,
          "model": "gemini-4-hydrogen-high",
          "n": 3,
          "started": "2026-12-01T18:37:19+0200",
          "status": "needs_review"
        }
      ],
      "created": "2026-12-01T18:18:57+0200",
      "kind": "worker",
      "model": "claude-opus-4-6-thinking",
      "owns": [
        "scopepilot/scheduler.py",
        "scopepilot/accounts.py",
        "scopepilot/handoff.py",
        "tests/test_m20_fx2.py"
      ],
      "prompt_file": "/home/andrius/.local/state/cli-team/scopepilot/tasks/M20-FX2/prompt.md",
      "rationale": "D-211 free Antigravity Opus for multi-path attempt diagnostics",
      "review_of": null,
      "reviews": [
        {
          "attempt": 2,
          "by": "team_lead",
          "decision": "reject",
          "error_class": "incorrect_result",
          "evidence": "D-214 F3 requires recording known evidence on actual terminal paths. CLI account revoke, handoff and direct submit and autopilot stop/submit still call without a runner or diagnostics (scopepilot/cli.py:482,643,669 and scopepilot/autopilot.py:188,1007); focused tests mostly inject runner directly, so known durable evidence is dropped in normal use. Scheduler change also needs M17 merge review.",
          "ts": "2026-12-01T18:33:13+0200"
        },
        {
          "attempt": 3,
          "by": "team_lead",
          "decision": "reject",
          "error_class": null,
          "evidence": "D-221 final cycle: worker diff is committed in ccded68 and reviewed at milestone level; close residual worker ownership so the authorized FX4 correction can edit shared files. Formal task acceptance remains unavailable in this legacy ledger without per-task critics.",
          "ts": "2026-12-01T21:16:47+0200"
        }
      ],
      "status": "closed",
      "task": "M20-FX2",
      "team": "M20",
      "tier": "B",
      "workspace": "/home/andrius/Projects/wt-scopepilot-M20"
    },
    {
      "agent": "agy",
      "attempts": [
        {
          "account": "agy-studio.bars2",
          "agent": "agy",
          "ended": "2026-12-01T18:19:46+0200",
          "exit": 1,
          "model": "claude-opus-4-6-thinking",
          "n": 1,
          "started": "2026-12-01T18:19:36+0200",
          "status": "failed"
        },
        {
          "account": "agy-andrius.daranda",
          "agent": "agy",
          "ended": "2026-12-01T19:04:10+0200",
          "exit": 0,
          "model": "gemini-4-hydrogen-xhigh",
          "n": 2,
          "started": "2026-12-01T18:51:18+0200",
          "status": "needs_review"
        }
      ],
      "created": "2026-12-01T18:19:32+0200",
      "kind": "worker",
      "model": "claude-opus-4-6-thinking",
      "owns": [
        "scopepilot/autopilot.py",
        "scopepilot/threats.py",
        "tests/test_m20_fx3.py"
      ],
      "prompt_file": "/home/andrius/.local/state/cli-team/scopepilot/tasks/M20-FX3/prompt.md",
      "rationale": "D-211 Antigravity Opus for tier A fallback and bounded attempt enforcement",
      "review_of": null,
      "reviews": [
        {
          "attempt": 2,
          "by": "team_lead",
          "decision": "reject",
          "error_class": null,
          "evidence": "D-221 final cycle: worker diff is committed in ccded68 and reviewed at milestone level; close residual worker ownership so the authorized FX4 correction can edit shared files. Formal task acceptance remains unavailable in this legacy ledger without per-task critics.",
          "ts": "2026-12-01T21:16:47+0200"
        }
      ],
      "status": "closed",
      "task": "M20-FX3",
      "team": "M20",
      "tier": "A",
      "workspace": "/home/andrius/Projects/wt-scopepilot-M20"
    },
    {
      "agent": "agy",
      "attempts": [
        {
          "account": "agy-studio.bars2",
          "agent": "agy",
          "ended": "2026-12-01T21:30:22+0200",
          "exit": 0,
          "model": "gemini-4-hydrogen-xhigh",
          "n": 1,
          "started": "2026-12-01T21:17:05+0200",
          "status": "needs_review"
        }
      ],
      "created": "2026-12-01T21:16:55+0200",
      "kind": "worker",
      "model": "gemini-4-hydrogen-xhigh",
      "owns": [
        "scopepilot/runners.py",
        "scopepilot/outputs.py",
        "scopepilot/autopilot.py",
        "tests/test_m20_fx4a.py"
      ],
      "prompt_file": "/home/andrius/.local/state/cli-team/scopepilot/tasks/M20-FX4A/prompt.md",
      "rationale": "D-221 final AC-D1 correction: preserve unavailable-vs-empty log evidence",
      "review_of": null,
      "reviews": [
        {
          "attempt": 1,
          "by": "team_lead",
          "decision": "reject",
          "error_class": null,
          "evidence": "D-221 relay: FX4A diff reviewed and focused AC-D1-F6/FX1/D1 tests pass (19 passed) after lead test-expectation compatibility updates; close ownership so sequential FX4B can edit runners.py. Formal acceptance remains unavailable without per-task critic in this legacy ledger.",
          "ts": "2026-12-01T21:31:49+0200"
        }
      ],
      "status": "closed",
      "task": "M20-FX4A",
      "team": "M20",
      "tier": "B",
      "workspace": "/home/andrius/Projects/wt-scopepilot-M20"
    },
    {
      "agent": "agy",
      "attempts": [
        {
          "account": "agy-useris20x",
          "agent": "agy",
          "ended": "2026-12-01T21:48:30+0200",
          "exit": 0,
          "model": "gemini-4-hydrogen-xhigh",
          "n": 1,
          "started": "2026-12-01T21:31:59+0200",
          "status": "needs_review"
        }
      ],
      "created": "2026-12-01T21:31:49+0200",
      "kind": "worker",
      "model": "gemini-4-hydrogen-xhigh",
      "owns": [
        "scopepilot/runners.py",
        "scopepilot/cli.py",
        "scopepilot/ao_agent.py",
        "tests/test_m20_fx4b.py"
      ],
      "prompt_file": "/home/andrius/.local/state/cli-team/scopepilot/tasks/M20-FX4B/prompt.md",
      "rationale": "D-221 final AC-D1 correction: real terminal paths and Acpx cancelled/running evidence",
      "review_of": null,
      "reviews": [
        {
          "attempt": 1,
          "by": "team_lead",
          "decision": "reject",
          "error_class": null,
          "evidence": "D-221 relay: FX4B diff reviewed; focused AC-D1-F3-R2/FX2 tests pass (17 passed) and full pre-commit non-live suite passes (1635 passed, 3 deselected). Close ownership for final milestone commit/critic; formal acceptance remains unavailable without per-task critic in this legacy ledger.",
          "ts": "2026-12-01T21:51:59+0200"
        }
      ],
      "status": "closed",
      "task": "M20-FX4B",
      "team": "M20",
      "tier": "B",
      "workspace": "/home/andrius/Projects/wt-scopepilot-M20"
    },
    {
      "agent": "agy",
      "attempts": [
        {
          "account": "agy-andrius.daranda",
          "agent": "agy",
          "ended": "2026-12-01T22:22:52+0200",
          "exit": 0,
          "model": "gemini-4-hydrogen-xhigh",
          "n": 1,
          "started": "2026-12-01T22:06:41+0200",
          "status": "needs_review"
        }
      ],
      "created": "2026-12-01T22:06:20+0200",
      "kind": "worker",
      "model": "gemini-4-hydrogen-xhigh",
      "owns": [
        "scopepilot/runners.py",
        "scopepilot/outputs.py",
        "scopepilot/scheduler.py",
        "tests/test_m20_fx5.py",
        "tests/test_m20_fx4a.py"
      ],
      "prompt_file": "/home/andrius/.local/state/cli-team/scopepilot/tasks/M20-FX5/prompt.md",
      "rationale": "D-223 short final AC-D1 correction: F7 unavailable log bytes, F8 exact empty logs, F3 running-at-terminal backfill",
      "review_of": null,
      "reviews": [
        {
          "attempt": 1,
          "by": "team_lead",
          "decision": "reject",
          "error_class": null,
          "evidence": "D-223 relay: FX5 diff reviewed; focused AC-D1 F3/F7/F8 suite passes (30 passed) and full pre-commit non-live suite passes (1642 passed, 3 deselected). Close ownership for final milestone commit/critic; formal acceptance remains unavailable without per-task critic in this legacy ledger.",
          "ts": "2026-12-01T22:29:29+0200"
        }
      ],
      "status": "closed",
      "task": "M20-FX5",
      "team": "M20",
      "tier": "B",
      "workspace": "/home/andrius/Projects/wt-scopepilot-M20"
    },
    {
      "agent": "codex",
      "attempts": [
        {
          "account": "codex-personal",
          "agent": "codex",
          "ended": "2026-12-01T18:12:32+0200",
          "exit": 0,
          "model": "gpt-6.1-terra",
          "n": 1,
          "report_file": "/home/andrius/.local/state/cli-team/scopepilot/tasks/M20-CRITIC/attempt-1.report.json",
          "report_file_sha256": "a289a6e6aba1ce466bef0b7817fce2465c19dbf5683b611125b03c64eb48c4c8",
          "started": "2026-12-01T18:10:59+0200",
          "status": "needs_review"
        },
        {
          "account": "codex-vss",
          "agent": "codex",
          "ended": "2026-12-01T20:45:40+0200",
          "exit": 0,
          "model": "gpt-6.1-terra",
          "n": 2,
          "report_file": "/home/andrius/.local/state/cli-team/scopepilot/tasks/M20-CRITIC/attempt-2.report.json",
          "report_file_sha256": "69c25ce15c4b2820d0978341f25b7edd998123150bb57e21aeee4eaad9b57d0e",
          "started": "2026-12-01T20:44:10+0200",
          "status": "needs_review"
        },
        {
          "account": "codex-work",
          "agent": "codex",
          "ended": "2026-12-01T21:56:50+0200",
          "exit": 0,
          "model": "gpt-6.1-terra",
          "n": 3,
          "report_file": "/home/andrius/.local/state/cli-team/scopepilot/tasks/M20-CRITIC/attempt-3.report.json",
          "report_file_sha256": "a0e63678e8fc713afb5f95b5733c45067412e61017ff12a9d9192348be343ee9",
          "started": "2026-12-01T21:55:00+0200",
          "status": "needs_review"
        },
        {
          "account": "codex-vss",
          "agent": "codex",
          "ended": "2026-12-01T22:34:30+0200",
          "exit": 0,
          "model": "gpt-6.1-terra",
          "n": 4,
          "report_file": "/home/andrius/.local/state/cli-team/scopepilot/tasks/M20-CRITIC/attempt-4.report.json",
          "report_file_sha256": "65bca4c6e2241bd5386b51da099ae41cfd7a59d2f812fb062fca2eed11135a0d",
          "started": "2026-12-01T22:32:50+0200",
          "status": "needs_review"
        }
      ],
      "created": "2026-12-01T18:06:16+0200",
      "kind": "critic",
      "model": "gpt-6.1-terra",
      "owns": [],
      "prompt_file": "/home/andrius/.local/state/cli-team/scopepilot/tasks/M20-CRITIC/prompt.md",
      "rationale": "independent milestone critic over combined M20 diff",
      "review_of": "M20",
      "reviews": [
        {
          "attempt": 1,
          "by": "team_lead",
          "decision": "reject",
          "error_class": null,
          "evidence": "Round-1 report reviewed and adjudicated as binding; F1-F5 corrections are committed in ccded68 and this completed critic attempt is superseded so the granted round-2 review can run.",
          "ts": "2026-12-01T20:44:10+0200"
        },
        {
          "attempt": 2,
          "by": "team_lead",
          "decision": "reject",
          "error_class": null,
          "evidence": "Round-2 report adjudicated and recorded: F1/F2/F4/F5 resolved, but valid F3/F6/A1 items keep M20 blocked; attempt is complete and superseded pending architect direction.",
          "ts": "2026-12-01T20:47:11+0200"
        },
        {
          "attempt": 3,
          "by": "M20-lead",
          "decision": "reject",
          "error_class": null,
          "evidence": "round-3 report sha256 a0e63678e8fc713afb5f95b5733c45067412e61017ff12a9d9192348be343ee9 recorded in M20 milestone critique; attempt adjudicated as completed/superseded after lead review",
          "ts": "2026-12-01T21:57:35+0200"
        },
        {
          "attempt": 4,
          "by": "M20-lead",
          "decision": "reject",
          "error_class": null,
          "evidence": "round-4 report recorded in M20 milestone critique; attempt adjudicated as completed/superseded after lead review",
          "ts": "2026-12-01T22:34:44+0200"
        }
      ],
      "status": "rejected",
      "task": "M20-CRITIC",
      "team": "M20",
      "tier": "A",
      "workspace": "/home/andrius/Projects/wt-scopepilot-M20"
    }
  ],
  "worker_logs_inspected": false
}
```
