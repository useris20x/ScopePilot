# ScopePilot

A local coordinator that orchestrates coding agents (PM, Architect,
Worker, Critic) against an approved project goal — and only lets work
ship after it passes independent, versioned gates.

The contract it implements is [`Technical_Specification.md`](Technical_Specification.md)
(which names the system "Goalweave"). Status: **all four spec increments
implemented at engineering-evidence level — 200 tests, S1/U1–U3/I2–I11,
plus structured role output (schemas, parser, failure classification,
pool failover) pending its M3 scheduler wiring, and M4 policy-as-data,
quota probes and the spend guard.**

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
- **Scheduling** — one atomic transaction reserves the account slot, the
  global worker slot, a monotonic **fence**, and the dispatch intent.
  After a crash, `reconcile` reattaches, releases, or quarantines attempts
  based on runner evidence.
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
- **Git promotion** — workers push only into `refs/scopepilot/attempts/*`
  (enforced by an update hook). Approved candidates integrate serially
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

**Scope (M3).** These APIs are delivered and integration-tested but not
yet wired into `scheduler.py`/`cli.py` — today no coordinator code calls
`parse_output`, `classify_failure` or `next_pool_member`. M3 connects
runner collection → parse/bind → classify → failover-dispatch inside the
attempt lifecycle.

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

**Scope (M4).** `policy.py` and `quota.py` are delivered and
integration-tested but not yet wired into `scheduler.py`/`cli.py` — no
coordinator code calls them yet.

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

There is no daemon — each CLI invocation is one coordinator action over
the SQLite data dir. Full walkthrough of every command is in the repo
history (`git log`) and exercised end-to-end by
`tests/test_d_release.py`.

## Tests

```sh
python3 -m pytest tests/ -m "not live"   # everything (200 tests)
python3 -m pytest tests/ -m smoke        # S1 only
```

Markers mirror spec §9: `smoke`, `unit`, `integration`, `live`.
Integration tests use real `git`, real SQLite, disposable repos,
`FakeClock` for controlled time and `FakeRunner` — a provider double that
persists on disk so it survives simulated coordinator restarts.

## Not done / caveats

- `acpx` and `Orchestrator.inc` runners are stubs: neither is installed
  here, and adapters must be built against pinned real versions
  (spec §6.2/§6.3). Until then only the `fake` backend launches.
- Verifier executes checks as the current uid with a scrubbed env
  (recorded shortcut) — needs `setpriv`/`bwrap` + no-network before live.
- Live release evidence (real accounts, second-workstation AO handoff,
  canaries, provider-verified assurance) is pending by design — it needs
  credentials, not more code.
- Output parse/classify/failover exists (`outputs.py`,
  `accounts.next_pool_member`) but is not yet called by the scheduler —
  M3 wires it into the attempt lifecycle.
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
  verifier.py   trusted checks + result binding
  gates.py      submission pipeline + critic verdicts
  handoff.py    fence+queue successor, operator attach
  promotion.py  staging integrate, CAS publish, backup/restore
  milestone.py  milestone gate → publish
  runners.py    Runner protocol, FakeRunner, AcpxRunner stub
  outputs.py    role-output parse/bind/classify (M3 wires it in)
  policy.py     policy loading, routing selectors, spend guard
  quota.py      provider quota probes (classify → cooldown/expired)
  templates/    project skeleton + default policy.toml
  schemas/      bundled JSON schemas + stdlib validator
  cli.py        `scopepilot` command
tests/          helpers.py + S/U/I/D test files
```
