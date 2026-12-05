# ScopePilot

A local coordinator that orchestrates coding agents (PM, Architect,
Worker, Critic) against an approved project goal — and only lets work
ship after it passes independent, versioned gates.

The contract it implements is [`Technical_Specification.md`](Technical_Specification.md)
(which names the system "Goalweave"). Status: **all four spec increments
implemented at engineering-evidence level, covering S1/S2, U1–U3, I1–I11,
the project template, usage limits, the D-12 worker sandbox, the release
scenario, plus M3 autopilot daemon, change-only alerts and full scheduler
wiring (structured role output, failover, verification, critic pipeline,
serial staging integration), M4 policy-as-data, quota probes and the
spend guard, M5 multi-project scheduling, the M6 owner channel
(decision routing, notifications and milestone reports), and the M9 AO
worker integration (`ao sessions|spawn-worker|resolve` behind
flock-held spawn locks).**

## What it does

- **Accounts** — enroll/verify/drain/revoke provider accounts with role +
  backend grants, assurance levels, capacity, cooldowns. Dispatch picks an
  *exact* account or a named *pool* member — an exact selector never
  silently falls back. Per-account `enable`/`disable`, and usage caps:
  rolling-5h and weekly attempt-seconds limits plus a per-project seconds
  budget so one project can't burn the quota (`account usage` reports).
- **Project template** — `project create` always materializes the shipped
  skeleton (`scopepilot/templates/project`, from
  `ScopePilot_Project_Template.zip`) into `<data>/sot/<id>` as a fresh git
  repo: kickoff gates, brief, sources-of-truth table, ADR/risk registers,
  implementation plan, task packets, check register, runbook. `project.json`
  is stamped with the project id; the content digest and template commit
  SHA are recorded on the project row.
- **Local agents** — backend `local` runs enrolled localhost CLIs
  (claude, devin, antigravity, kiro-cli, codex, opencode, windsurf) through
  `LocalRunner`: pid-tracked spawn, `{packet}` prompt templating,
  cancel/collect. `account discover --enroll` probes PATH and registers
  them.
- **acpx backend** — `AcpxRunner` runs unattended attempts through the
  installed `acpx` 0.23.0 (`ao` 0.15.6 is probed for readiness reports):
  pinned-version check, attempt-scoped sessions and candidate refs,
  verified cancel. Every worker runs inside `scopepilot/sandbox.py` —
  a rootless `bwrap` namespace (D-12): uid 1500, private pid/ipc/uts/
  cgroup namespaces, controlled network egress through an outer
  `slirp4netns` user-mode network namespace, an empty rootfs where only
  the attempt's worktree and push inbox are bound read-write, a
  per-attempt HOME at `<inbox>/home` for acpx/manual workers (or the
  catalog-declared account HOME for enrolled catalog workers), and a
  fixed `TRUSTED_ENV` child allowlist that refuses credential-looking
  values. Devin catalog launchers force `--process-model in-process`,
  and the account-state daemon directory is masked, so the worker cannot
  attach to a host daemon through the mounted account state. Host loopback
  and host abstract AF_UNIX endpoints are unreachable from the worker.
  A detached supervisor sanitizes
  provider output and persists the exit code durably, so `probe`/
  `collect` recover evidence across coordinator restarts.
  `scopepilot readiness` records per-account adapter/AO versions, backend
  readiness and canary result as `readiness.probe` events; `--canary`
  opts into the authenticated subscription-model canary.
- **Scheduling** — one atomic transaction reserves the account slot, the
  global worker slot, a monotonic **fence**, an authorized `deadline_at`
  (the project's `attempt_seconds_limit` or a mandatory 3600 s default),
  and the dispatch intent. The start request carries an immutable,
  digest-bound packet: task identity, the approved `task_spec` text
  resolved from `sot_path` or the canonical repo at `base_sha`,
  outcome/journey, allowed paths, criteria and the concrete
  `check_definitions` argv — drift between reserve and launch aborts the
  launch. After a crash, `reconcile` reattaches, releases, or quarantines
  attempts based on runner evidence; ambiguous launches hold their slots
  quarantined until termination is proven.
- **Contracts** — versioned task contracts (goal → milestone → task →
  criterion → check → evidence). Dependency cycles, cross-project deps and
  outcome-less tasks are rejected. Revising a task invalidates old
  verdicts and fences.
- **Decisions** — four authority classes; deadline-based defaults fire
  only when authorized. Pausing a task stops execution and frees its slot
  so unrelated work keeps moving.
- **Trusted verification** — check definitions live in coordinator state,
  never in the worker-writable tree. Checks run in throwaway worktrees
  with a scrubbed environment; results bind to
  SHA + check + env + fixture digests.
- **Gates** — submissions are validated for ancestry and allowed-path
  scope *before* checks run. Critic verdicts (PASS / CHANGES_REQUIRED /
  INCONCLUSIVE) are rejected on stale SHAs, wrong subjects, superseded
  criteria revisions and missing criterion coverage. Disputes get exactly
  one adjudication.
- **Git promotion** — workers push only into a per-attempt inbox
  (`<data>/inbox/<attempt>.git`; the clone's origin fetch *and* push URLs
  point there, so it never spells the canonical path) whose update hook
  admits only `refs/scopepilot/attempts/<attempt>/*`. On the host a
  `pre-receive` hook mirrors accepted refs into canonical *before* the
  push is accepted; inside the D-12 sandbox canonical is unmounted, so
  the coordinator mirrors inbox → canonical in `submit_candidate`/
  `reconcile`, failing closed when the candidate SHA is absent. Approved
  candidates integrate serially
  into `refs/heads/staging`. Publication to `refs/heads/accepted` is a
  compare-and-swap plus a unique marker ref in one git transaction, and is
  reconciled after interruption. Backup/restore covers DB + repos.
- **Handoff** — an attempt can be fenced and re-queued under a new fence
  for a supervised backend (AO-style), which submits through identical
  gates after operator attach.
- **Role output** — every role ends with one strict JSON artifact
  (worker report, critic verdict, plan) validated against bundled
  schemas. Unusable or misbound output is classified, charged or spared
  against the task budget, and routed to the next eligible pool member.

## How a release flows

```text
task add → plan approve → run start          (proposed → eligible → reserved → running)
worker pushes candidate → attempt submit     (fence + idempotency check)
submission verify                            (ancestry + scope + mandatory checks)
gate verdict --gate task ... --verdict PASS  (critic)
integrate                                    (serial merge → staging ref)
gate verdict --gate milestone ...            (bound to exact staging SHA)
milestone accept --journey-check ... --by pm (journey check → PM accept → CAS publish)
receipt --project ...                        (immutable event log)
```

Every transition writes one atomic DB outcome and an event; `receipt`
shows the whole chain (`task.proposed → … → promotion.applied`).

## Structured role output

Spec §6.2: an attempt's approval comes from a validated role artifact,
not a backend exit code. `scopepilot/outputs.py` + `scopepilot/schemas/`
implement the parse → bind → classify path.

**Schemas** (`scopepilot/schemas/*.schema.json`, shipped as package data,
validated by a stdlib validator — no dependency):

| Schema | Role | Binds | Carries |
|---|---|---|---|
| `worker_report` | worker | project, task, task_revision, attempt, candidate_sha | changed files, AC→code→test map, observed checks, risks |
| `critic_verdict` | critic | project, review job, gate, subject/criteria revisions, base+candidate SHAs | verdict, findings (severity P1/P2/P3, status open/resolved), assumptions |
| `plan` | pm, architect | project, goal_revision | milestones + tasks with ACs, owned paths, deadlines |

**Parsing** — `outputs.parse_output(role, text)` judges only the *final*
JSON object candidate in the text (prose and fenced blocks before it
are noise) and returns a `Result`. `Result.error` is `None` or one of
`empty` / `not_json` / `schema_invalid` / `binding_mismatch`. The last
candidate is authoritative: a trailing malformed `{...}` gives
`not_json`, a trailing strict-JSON object that fails the role schema
gives `schema_invalid` — neither ever falls back to an earlier valid
object — and non-strict JSON (single quotes, trailing commas, `NaN`) is
rejected. Callers then verify subject binding
with `Result.expect(task_id=…, task_revision=…, …)` — a valid doc bound
to another subject is `binding_mismatch`. Schema defaults apply during
validation: a finding without severity counts as **P2**, without status
as **open**; only open P1/P2 findings block a gate
(`Result.blocking_findings()`).

**Failure classification** — `outputs.classify_failure(result, log_text)`
returns `quota | auth | model | timeout | infra | incorrect_result`.
An evidenced provider-side signature in the adapter log (429, 401,
unknown model, timeout, connection refused, …) returns
`counts_against_budget=False` — infrastructure losses don't burn the
task's attempt budget. An empty/unusable artifact, a misbound artifact
(even if the log *mentions* quota), or an unexplained failure is
`incorrect_result` and always counts.

**Pool failover** — `accounts.next_pool_member(conn, selector,
failed_account, *, project_id, role, backend, tried_accounts, …)`
returns the next eligible member of a pool selector in stable
`account_id` order starting after `failed_account` and wrapping,
skipping members that are disabled, cooled, revoked, capped or in
`tried_accounts` — a required keyword argument with no default: every
account already attempted for the dispatch must be listed or earlier
members may be revisited. It returns `None` once every member is tried
or ineligible; an *exact* selector never substitutes. It complements
`accounts.select_account` (which ranks by load and doesn't know what was
tried): the failover pick is what makes a retry land on a fresh identity.

**Delivered in M3.** `scopepilot.autopilot` connects the full attempt
lifecycle: runner collection → `outputs.parse_output` validation →
`outputs.classify_failure` → `accounts.next_pool_member` failover with
`tried_accounts` tracking → `scheduler.submit_candidate` → objective
verification → critic queueing and verdict ingestion → serial staging
integration.

## Policy (`policy.toml`), quota probes and spend guard

M4 turns routing, critic-tier, deadline, cap and spend rules into data.
`scopepilot/policy.py` loads and strictly validates a TOML policy —
`load_policy(path=None)`; `None` loads the packaged
`scopepilot/templates/policy.toml`.

**`policy.toml` sections** (the shipped default):

- `spend_limit_usd` — USD cap; the default `0` refuses every paid model.
- `[roles]` — role → account selector:
  `{ mode = "pool", name = "workers" }` picks by load from a named pool;
  `{ mode = "exact", account = "id" }` (or `id = "…"`) pins one identity
  and never substitutes.
- `[tiers]` — review tiers `A`/`B`/`C` → critic pool name; `"none"`
  (allowed for `C` only) means no independent critic.
- `[caps]` — `[caps.agents]` per-agent and `[caps.pools]` per-pool
  concurrency caps (positive ints; flat `[caps]` keys also allowed).
- `[deadlines]` — `milestone`/`task`/`critic` hours (defaults 8/3/2;
  only the kinds set are overridden).
- `[models]` — every model the coordinator may route, each a table with
  `paid = true|false`.

Validation is strict: unknown keys, missing required tables and bad
values raise `PolicyError` naming the dotted key path
(`roles.worker.name`, `tiers.D`, `models.x.paid`, …).

**Routing helpers** — `route(policy, role)` returns a copy of the
selector dict consumed by `accounts.select_account` /
`accounts.next_pool_member`; `critic_pool(policy, tier)` returns the
critic pool name or `None` for `"none"`; `deadline_hours(policy, kind)`
returns the configured or default hours. Unknown roles, tiers and kinds
raise `PolicyError`.

**Spend guard** — `check_spend(policy, model, projected_usd=0,
spent_usd=0)` fails closed. It raises `SpendRefused` (a `PolicyError`)
for a model missing from `[models]`, for a `paid = true` model while
`spend_limit_usd = 0`, and whenever `spent_usd + projected_usd` crosses
the limit — so at the default USD 0 only listed free models pass.

**Quota probes** — `quota.probe(conn, account_id, argv, *, now,
timeout_s=60)` runs the configured probe argv once — `shell=False`, no
retry loop — captures stdout+stderr and classifies the outcome:

| outcome | signature | DB effect |
|---|---|---|
| `available` | exit 0, no failure signature | none |
| `quota` | 429 / rate-limit / usage-limit patterns | `set_health("cooldown")` |
| `auth` | 401 / 403 / unauthorized / expired-credential patterns | `set_health("expired")` |
| `unknown` | other nonzero exit, timeout, exec failure | none |

On `quota` a reset time is parsed from the output (`retry-after: N`,
"resets in 5m", epoch `reset_at=…`, ISO-8601) and stored as
`cooldown_until`; with no parseable reset the cooldown defaults to
`now + 3600`. `ProbeResult` compares equal to its outcome string and
also supports `["outcome"]` / `.get()` mapping access. A cooled-down or
expired account fails `accounts.eligibility`, so
`accounts.next_pool_member` fails the dispatch over to the next pool
member; once a cooldown lapses the account is eligible again.

**Scope (M4).** Dispatch enforces the policy's routing, cap and spend
rules; the quota probe API is implemented and integration-tested.

## Multi-project operation

Each `[projects.<id>]` policy entry can set a scheduling `priority`,
`spend_limit_usd`, and per-role concurrency limits under
`[projects.<id>.caps]` (for example, `workers = 2`). The autopilot uses
each project's canonical repository at
`<data_dir>/repos/<project-id>.git`; a single-project deployment retains
the legacy `canon.git` fallback next to the data directory (for example,
`<data_dir>/../canon.git`). Each `tick_all` runs one
weighted-fair-share dispatch round across active projects, so projects
share account and worker capacity according to priority without one
project draining the pool.

## Owner channel (M6)

The owner is interrupted only for things that need a human: a
`design_flaw` (a flaw that changes what the owner approved) and
`spend_over_limit` (projected spend above the project's
`spend_limit_usd`, set with `project set-spend-limit`). Every other
`decision ask` class is auto-decided inside the same transaction — the
default action is applied and the row is recorded
`answered_by="coordinator"` — and an unknown class is refused. A
`spend_over_limit` ask at or under the limit auto-decides the same way;
only the over-limit projection stays open as an owner question.

```sh
python3 -m scopepilot --data-dir .scopepilot owner questions [--project P]
python3 -m scopepilot --data-dir .scopepilot owner answer Q-… --text "…"
python3 -m scopepilot --data-dir .scopepilot owner reports [--project P] [--since TS]
```

### Notifications: at-least-once, idempotent per question

Each owner-bound `ask` mints a fresh `question_id` (`Q-…`) and queues
one notification `owner_question:<qid>` (reports use `report:<id>`).
Repeating an identical ask is a new question and notifies again —
deduplication is keyed on the question, not the ask's content. What
is idempotent is delivery of that one question: the notification row
is `INSERT OR IGNORE`d on `owner_question:<qid>`, a delivered row is
never pending again, and every attempt — the first try and each
retry — hands the sink the same idempotency identity in
`SCOPEPILOT_NOTIFY_ID`. Delivery is **at-least-once**: the default
sink appends one deduplicated JSON line per question to
`<data-dir>/outbox/owner.jsonl`; a policy `notification_command` argv
(no shell, `notification_timeout_s` default 10 s) receives the
payload JSON on stdin with the identity in `SCOPEPILOT_NOTIFY_ID`. A
failed command is recorded (`attempts`, `last_error`) and retried on
the next tick — never lost — and a crash after the receiver acted but
before the delivered commit can invoke it again, so receivers should
deduplicate durably by `question_id`.

### Milestone reports and derived export

`milestone accept` writes one report per milestone
(`accepted:<rev>`), and change-only blocked/overdue transitions write
more; nothing is emitted when nothing changed. The `reports` table row
— full markdown text included — is the source of truth and commits
inside the writer's transaction, so a rollback leaves no file behind.
The markdown under `<data-dir>/reports/<milestone>-<rev>-<report_id>.md`
is a **derived export**: `export_pending` runs on every tick and from
`owner reports` / `decision tick`, refuses inside an open transaction,
writes via a unique tmp file plus `os.replace`, then marks
`exported_at`. It is idempotent — a crash between write and mark only
re-exports identical bytes, and file names are bound to the report row
id, so they are never reused.

## Autopilot daemon (`scopepilot.autopilot`) and change-only alerts

M3 delivers the autonomous coordinator loop, change-only progress monitoring,
and systemd daemon management.

### The 9-step tick kernel

`autopilot.tick(conn, project_id, runners, *, now, policy=None) -> TickReport`
executes one deterministic, idempotent coordinator cycle across the project.
If no runner output is pending and no deadline is due, a second tick changes
nothing. The 9 ordered steps:

1. **`decisions.apply_due_defaults`** — applies configured deadline defaults
   to pending decision requests whose timeout has elapsed.
2. **`scheduler.reconcile` and `promotion.reconcile_promotions`** — crash
   reconciliation: reattaches running attempts against runner evidence (or
   quarantines/releases them) and retries interrupted staging promotions or
   accepted CAS publications.
3. **Runner output collection and `outputs.parse_output` validation** — inspects
   and collects finished runner handles; parses role JSON output with
   `outputs.parse_output(role, text)` and validates schema compliance and
   subject bindings (`Result.expect`). On invalid output or execution failure:
   - Classifies failure via `outputs.classify_failure(result, log_text)`:
     provider quota sets health to `cooldown` (1h cooldown window);
     auth failure marks account `expired`.
   - Fails attempt via `scheduler.stop_attempt(conn, att_id, final_state="failed")`.
   - Tracks `tried_accounts` across all attempts for the current task revision.
   - Pool failover: selects the next eligible pool member via
     `accounts.next_pool_member(..., tried_accounts=tried)` and pins it as an
     exact selector (`{"mode": "exact", "id": next_acc}`) on the task for the
     next attempt. If the pool is exhausted or selector was exact, sets task status
     to `waiting`.
   - Budget guard: infrastructure and provider losses (`counts_against_budget=False`)
     do **not** increment `repair_count` or burn the task's attempt budget.
     Unexplained or malformed outputs (`incorrect_result`) increment `repair_count`;
     when `repair_count >= max_attempts`, the task is marked `deferred`.
4. **`scheduler.submit_candidate`** — generates submission receipts with candidate
   SHAs and report digests for valid completed worker reports
   (`idempotency_key=f"autopilot-{att['attempt_id']}"`).
5. **`gates.verify_submission`** — runs objective verification against the
   canonical repository in throwaway worktrees with scrubbed environment for
   all unverified submissions.
6. **Critic task queueing per tier** — evaluates verified worker tasks against
   `policy.critic_pool(policy, tier)`:
   - If critic pool is `"none"` (allowed for Tier C cosmetic/low-risk tasks),
     skips critic review and auto-approves the task (`task.status='approved'`).
   - For Tiers A and B, queues an idempotent critic review task
     (`critic-<task>-r<rev>-<attempt>`) with a pool selector pointing to the
     configured critic pool.
7. **`gates.record_verdict`** — consumes collected critic verdicts, binding
   evidence to criteria and candidate SHAs. Open P1/P2 blocking findings
   (`res.blocking_findings()`) strictly enforce that a reported `PASS`
   downgrades to `CHANGES_REQUIRED`.
8. **`promotion.integrate`** — serial integration of approved worker tasks into
   `refs/heads/staging`.
9. **`scheduler.dispatch_pass`** — atomic dispatch pass: reserves account slot,
   worker slot, fence, and dispatch intent for eligible tasks within concurrency
   limits.

`TickReport` tracks outcomes per step (`defaults_applied`, `reconciled`,
`promotions_reconciled`, `collected`, `submitted`, `verified`, `critics_queued`,
`verdicts_recorded`, `integrated`, `dispatched`) and provides `.did_work` and
`.idle` status properties.

### Daemon loop and process lifecycle

`autopilot.run_forever(data_dir, project_id, *, interval_s=2.0, once=False, ...)`
wraps `tick()` in a persistent daemon:

- **Exclusive PID lock** — opens `<data_dir>/autopilot.pid` with non-blocking
  `fcntl.flock(LOCK_EX | LOCK_NB)` and writes the running PID. Raises
  `Conflict` if another daemon instance is already active for the data directory.
- **Graceful termination** — traps `SIGTERM` and `SIGINT` via a signal handler
  flag. When a signal is received during a tick, the tick finishes completely
  before exiting cleanly, removing the PID lock file.
- **Tick pacing** — runs ticks every `interval_s` (default 2.0s), sleeping in
  short 50ms slices so shutdown signals respond promptly. If `once=True` is set,
  exits immediately after a single tick.

### CLI entry point

```sh
python3 -m scopepilot.autopilot --data-dir D --project P [--once] [--interval S] [--policy PATH]
```

### Systemd user unit template

The bundled service template at
[`scopepilot/templates/scopepilot-autopilot.service`](scopepilot/templates/scopepilot-autopilot.service)
enables background supervision under `systemd --user`:

```ini
[Unit]
Description=ScopePilot Autopilot Daemon (%i)
After=default.target

[Service]
Type=simple
ExecStart=/usr/bin/env python3 -m scopepilot.autopilot --data-dir %h/.scopepilot --project %i
Restart=on-failure
RestartSec=5
KillSignal=SIGTERM
TimeoutStopSec=60

[Install]
WantedBy=default.target
```

To install and enable supervision for project `notes-b`:

```sh
mkdir -p ~/.config/systemd/user
cp scopepilot/templates/scopepilot-autopilot.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now scopepilot-autopilot@notes-b.service
```

### Change-only alerts (`scopepilot.alerts`)

`scopepilot/alerts.py` provides progress notifications without log flooding:

- **`state_snapshot(conn, project_id)`** extracts the canonical status of all tasks,
  promotions, and milestone verdicts.
- **`state_digest(conn, project_id)`** computes a deterministic SHA-256 hex digest
  of the sorted canonical state snapshot.
- **`emit_if_changed(conn, project_id, ...)`** compares the current digest against
  the last recorded digest (read from the SQLite event log or in-memory tracker).
  Only when task or milestone statuses change does it:
  1. Emit a single-line alert to stdout / stream:
     ```text
     scopepilot alert [notes-b] digest=3a8f9c12b704 tasks=t1:delivered,t2:staged milestones=M1:in_progress
     ```
  2. Atomically record an `alert.state_changed` event in the coordinator DB.
  When the state set is unchanged, emission is completely suppressed.

## Quick start

```sh
python3 -m scopepilot --data-dir .scopepilot project create \
  --id notes-b --owner you --goal-rev G1
python3 -m scopepilot --data-dir .scopepilot account enroll \
  --id worker-a --alias wa --provider claude --harness claude-code \
  --owner you --grant notes-b:worker:fake
python3 -m scopepilot --data-dir .scopepilot account verify \
  --id worker-a --assurance operator-attested
python3 -m scopepilot --data-dir .scopepilot task add ...
python3 -m scopepilot --data-dir .scopepilot plan approve --project notes-b --milestone-rev M1
python3 -m scopepilot --data-dir .scopepilot run start --project notes-b
python3 -m scopepilot --data-dir .scopepilot run status --project notes-b
```

Coordinator actions can be executed manually step-by-step via the CLI
or driven autonomously by the M3 autopilot daemon:

```sh
# Run one tick pass or run continuously
python3 -m scopepilot.autopilot --data-dir .scopepilot --project notes-b --once
python3 -m scopepilot.autopilot --data-dir .scopepilot --project notes-b --interval 2.0
```

- Full walkthrough of every command is in the repo history (`git log`)
and exercised end-to-end by `tests/test_d_release.py` and `tests/test_m3_tick.py`.

## Running real workers

Enroll a local account with a `project:worker:local` grant and a launcher
argv template. For example:

```text
devin --model swe-2-flash-high --permission-mode dangerous --respect-workspace-trust false --print {packet}
codex exec --full-auto {packet}
```

`{packet}` receives the approved worker prompt. The launcher runs in the
attempt's clone, whose `origin` points to its per-attempt push inbox. The
worker pushes `HEAD` to the candidate ref named in the prompt; the inbox
mirrors the candidate into the canonical repository for submission and checks.

## Use ScopePilot with Orchestrator.inc workers

ScopePilot works with AO 0.15.6 in two ways. As the orchestrator,
`ao enable` points an AO project's orchestrator session at ScopePilot
through standing rules (below). As the worker runtime, ScopePilot
launches supervised AO worker sessions while staying the system of record
for contracts, dispatch, verification, gates and publish; these appear
as ordinary AO sessions in their AO project. Requires the `ao` CLI
(0.15.6 verified; set `AO_BIN` to point at a different binary; tests
use a fake).

```sh
# make ScopePilot the orchestrator of an AO project (saves the prior
# config to DATA_DIR/ao-adapter/PROJECT.json first; refuses a second enable)
python3 -m scopepilot --data-dir .scopepilot ao enable my-project --harness claude-code
python3 -m scopepilot --data-dir .scopepilot ao status my-project    # enabled|disabled|drifted
python3 -m scopepilot --data-dir .scopepilot ao disable my-project   # restore the saved config exactly
```

- `ao enable` sets the AO orchestrator to the given harness
  (`claude-code` or `codex`) with the packaged rules
  (`scopepilot/ao_rules.md`, `scopepilot-rules-version: 1`) as
  `orchestratorRules`. It refuses when `orchestratorRulesFile` is set
  or the AO config is missing or malformed. `ao disable` restores the
  saved agent and rules, checks them by read-back, and keeps the backup
  if anything differs.

```sh
# cross-check recorded attempts against live AO sessions (read-only)
python3 -m scopepilot --data-dir .scopepilot ao sessions my-project

# spawn a supervised AO worker for a reserved ao-backend attempt
python3 -m scopepilot --data-dir .scopepilot ao spawn-worker ATTEMPT_ID

# operator resolution for a quarantined or spawn-lock-held attempt
python3 -m scopepilot --data-dir .scopepilot ao resolve ATTEMPT_ID --session SESSION_ID
python3 -m scopepilot --data-dir .scopepilot ao resolve ATTEMPT_ID --none
```

- `ao spawn-worker` maps a reserved `ao`-backend attempt with a current
  fence to `ao spawn --project P --kind worker --harness H --model M
  --branch scopepilot/<attempt>/<base12> --base scopepilot/<attempt>-base
  --name N --prompt <packet> --account <id>`. The attempt's verified
  base ref is materialized first in the declared AO project repository
  (`projects.policy["ao_repo_path"]`), `--model` is the concrete model
  the dispatch was authorized with (the attempt's `dispatch.authorized`
  record, matched on task identity — a missing or mismatched record
  refuses before exec), and `--account` is exactly the
  reserved account's enrolled `credential_ref` — AO 0.15.6 documents
  per-session account binding for `claude-code`/`codex` only, so every
  other harness is refused before spawn. Spawn stdout is never parsed:
  the session id binds only from a post-spawn `ao session ls` diff
  against a persisted pre-spawn snapshot — exactly ONE NEW live session
  on the attempt's dedicated branch running the bound harness. Zero or
  multiple new matches, an unreachable listing or a post-exec spawn
  failure quarantines the attempt holding its slots.
- `ao sessions` runs a read-only `ao session ls` and cross-checks it
  against recorded attempt handles. The detection tick NEVER binds —
  an unaccounted live session warns once (`ao.owner_alert`,
  deduplicated per session id); only `ao spawn-worker`'s own post-spawn
  listing or the operator's `ao resolve` records a session. A novel
  session matching a spawn still resolving inside its window (lock
  held) is pending, not warned.
- `ao resolve ATTEMPT --session ID` verifies ID against a FRESH
  listing — live, worker-role, on the attempt's dedicated branch and
  harness, and absent from the persisted pre-spawn baseline — then
  binds it, returning the attempt to `running` while its fence and
  account stay current. `ao resolve ATTEMPT --none` requires ZERO
  sessions on the attempt's branch in a fresh listing, then stops the
  attempt and releases its slots — the only release path a
  quarantined NULL-handle attempt has. While an AO attempt holds the
  spawn lock or is quarantined without a recorded handle, every other
  release path (`attempt stop`, `account revoke`, `attempt handoff`,
  `decision ask`, `attempt submit`) refuses with a Conflict naming
  `ao resolve`.
- `attempt stop` on a recorded session is kill-then-confirm:
  `ao session kill` must run and a fresh listing must show the session
  gone before slots release; a failed kill or a still-live listing
  quarantines, retaining slots.
- Every `ao` call is an argv-list subprocess with a timeout — no shell,
  no AO internals. Only three AO verbs are ever invoked: `spawn`,
  `session ls`, `session kill`. A missing or failing `ao` is a clean
  error; every ambiguous outcome quarantines rather than leaking an
  untracked AO session.

### Spawn-lock recovery and threat model

At most one `ao spawn` per AO project is ever in flight: the
reserved→running claim takes `flock(LOCK_EX)` on
`<data>/locks/<project>.spawn.lock` in the same transaction, and the
spawned `ao` child inherits the fd, so the kernel lock lives while
EITHER the coordinator or the child lives. Recovery — `ao resolve`,
the only path that frees a crashed spawn's lock — releases the row
only when a non-blocking flock succeeds AND no recorded PID identity
is positively seen alive. Anything unproven keeps the lock held; the
design fails closed.

A lock row written before the flock mechanism (no `flock_path`) is
`legacy_unknown`: `ao sessions` reports it with a count and the operator
action "manual investigation required; no automatic release" — it is
never released automatically and `ao resolve` refuses it. The spawn
lock directory must sit on a filesystem with reliable local flock
semantics (ext2/3/4, XFS, tmpfs); anything else (NFS, FUSE, unknown)
refuses the spawn with a clear error.

Threat model: spawn-lock recovery protects against ACCIDENTAL faults
only — a crashed or killed coordinator, a timed-out or orphaned `ao`
child. Attackers with root or mount capability are out of scope.

## Tests

```sh
python3 -m pytest tests/ -m "not live"   # everything non-live
python3 -m pytest tests/ -m smoke        # S1 + live canary (skips unless enrolled)
python3 -m pytest tests/ -m live         # live canaries only
```

Markers mirror spec §9: `smoke`, `unit`, `integration`, `live`.
Integration tests use real `git`, real SQLite, disposable repos,
`FakeClock` for controlled time and `FakeRunner` — a provider double that
persists on disk so it survives simulated coordinator restarts. The acpx
adapter is covered by unit tests against a fake `acpx` binary plus
integration tests with real processes (I1 account isolation). The `live`
canary needs `SCOPEPILOT_LIVE_CANARY=1` and
`SCOPEPILOT_LIVE_ACPX_PROFILE=<enrolled profile dir>`; it skips otherwise.

The opt-in MVP release rehearsal is separate and host-specific:

```sh
SCOPEPILOT_LIVE_RELEASE=1 \
SCOPEPILOT_RELEASE_EVIDENCE=/path/to/evidence \
python3 -m pytest tests/test_live_release.py -q -s
```

It uses the real local Devin worker accounts `devin` and `devin-kk`, fresh
read-only Codex review profiles, the production bwrap+slirp worker path,
trusted behavioral checks, a blocked-task control, a failing-journey negative
control, exact-SHA publication, and backup/restore proof. It writes
`release-evidence.json` plus review stdout artifacts under the evidence
directory. It never reads provider credential or log files.

## Not done / caveats

- The Orchestrator.inc (AO) integration covers `ao enable|disable|status|sessions|spawn-worker|resolve`
  against AO 0.15.6. AO dispatch is operator-delegated by design: `run
  start` reserves an `ao` attempt and reports `ao-spawn-required`, then
  `scopepilot ao spawn-worker ATTEMPT` performs the fenced AO launch and
  session binding. There is no unattended in-process `AoRunner`.
- Verifier checks run by default in a rootless bwrap user namespace as
  uid/gid 1500 with no network and a private pid namespace. Mode `off`
  is an operator opt-out.
- Worker networking requires `slirp4netns` and `unshare` on the host.
  The digest-bound default is `worker_network_isolation="slirp4netns"`;
  a project policy may explicitly select `"shared"` only for legacy or
  test deployments, and the production readiness gate fails that
  configuration. The verifier's host root is still visible read-only to
  approved checks, so undeclared readable host inputs remain outside
  input-digest evidence.
- The accepted MVP live evidence uses operator-attested account identity.
  Provider-verified identity and authenticated canaries are not claimed:
  readiness records `canary_result=skipped` unless the operator explicitly
  opts into a canary.
- Real ScopePilot-managed AO worker sessions have been spawned, bound,
  observed and terminated through the operator-delegated path. A fresh
  acpx→AO handoff and second-workstation handoff rehearsal remain outside
  the accepted MVP evidence scope; treat them as future hardening work,
  not as supported release evidence.
- Only account/harness/backend combinations proven in the release evidence
  or current readiness matrix should be enabled for production use. Catalog
  entries that are merely backend-ready are not live-release proof.
- Distributed scheduling, dashboards and transcript sync are out of
  scope per the spec.

## Layout

```
scopepilot/
  db.py         schema v1-v3, migrations, tx, sqlite backup
  accounts.py   registry, grants, pools, selection
  scheduler.py  slots, fences, dispatch intents, submissions, reconcile
  contracts.py  task contracts, dep validation, plan approval
  decisions.py  decision classes, deadlines, defaults
  notify.py     owner notifications: deduped queue, command/outbox sinks
  reports.py    milestone reports (DB source of truth) + derived export
  verifier.py   trusted checks + result binding
  gates.py      submission pipeline + critic verdicts
  handoff.py    fence+queue successor, operator attach
  promotion.py  staging integrate, CAS publish, backup/restore
  milestone.py  milestone gate → publish
  runners.py    Runner protocol, FakeRunner, LocalRunner, AcpxRunner
  sandbox.py    D-12 rootless bwrap worker sandbox + slirp4netns egress
  netns.py      host-side worker network-namespace egress helper
  readiness.py  S2 probes: adapter/AO versions, backend readiness, canary
  outputs.py    role-output parse/bind/classify
  autopilot.py  9-step tick kernel, daemon loop, pid lock, CLI
  alerts.py     change-only state digests + alert emission
  policy.py     policy loading, routing selectors, spend guard
  quota.py      provider quota probes (classify → cooldown/expired)
  templates/    project skeleton, policy.toml, scopepilot-autopilot.service
  schemas/      bundled JSON schemas + stdlib validator
  cli.py        `scopepilot` command
tests/          helpers.py + S/U/I/D + M3 test files
```
