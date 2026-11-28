# ScopePilot

A local coordinator that orchestrates coding agents (PM, Architect,
Worker, Critic) against an approved project goal — and only lets work
ship after it passes independent, versioned gates.

The contract it implements is [`Technical_Specification.md`](Technical_Specification.md)
(which names the system "Goalweave"). Status: **all four spec increments
implemented at engineering-evidence level — 253 tests (252 non-live plus
one `live`-marked acpx canary), covering S1/S2, U1–U3, I1–I4/I6/I8, the
project template, usage limits, the D-12 worker sandbox and the release
scenario.**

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
  cgroup namespaces with shared network, an empty rootfs where only the
  attempt's worktree and push inbox are bound read-write, a per-attempt
  HOME at `<inbox>/home`, and a fixed `TRUSTED_ENV` child allowlist that
  refuses credential-looking values. A detached supervisor sanitizes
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

## Use ScopePilot from Orchestrator.inc

ScopePilot can be the orchestrating agent of an Orchestrator.inc (AO)
project: AO supplies supervised sessions while ScopePilot stays the
system of record for contracts, dispatch, verification, gates and
publish. Requires the `ao` CLI (0.15.6 verified; set `AO_BIN` to point
at a different binary — tests use a fake).

```sh
# one-time: point the AO project's orchestrator at ScopePilot
python3 -m scopepilot --data-dir .scopepilot ao enable my-project
python3 -m scopepilot --data-dir .scopepilot ao status my-project

# spawn a supervised AO worker for a queued/reserved ao-backend attempt
python3 -m scopepilot --data-dir .scopepilot ao spawn-worker ATTEMPT_ID

# restore the previous orchestrator config
python3 -m scopepilot --data-dir .scopepilot ao disable my-project
```

- `ao enable` copies the packaged orchestrator rules
  (`scopepilot/templates/ao/SCOPEPILOT_ORCHESTRATOR.md`) into the AO
  project's repo and sets the project's orchestrator agent and rules
  file via `ao project set-config` field flags, preserving every other
  saved config key. It snapshots the previous orchestrator config
  first; `ao disable` restores it and refuses to overwrite config that
  changed since. `--harness` picks the orchestrator harness (default
  `claude-code` when `ao agent ls` reports it authorized);
  `--rules-file` relocates the rules file inside the repo.
- `ao spawn-worker` maps a queued or reserved `ao`-backend attempt to
  `ao spawn --kind worker` — project, branch, name and prompt come from
  the attempt packet, and the worker's base ref is materialized in the
  AO project's own repository. The AO session id is recorded through
  the normal attach path, so fencing is never duplicated. The spawned
  harness must equal the enrolled account's harness (default `devin`)
  and be authorized in `ao agent ls`; for `claude-code`/`codex` the AO
  subscription account is verified via `ao account ls` and passed as
  `--account`.
- Every `ao` call is an argv-list subprocess with a timeout — no shell,
  no AO internals. A missing or failing `ao` is a clean error, and an
  ambiguous spawn failure quarantines the attempt (slots retained)
  rather than leaking an untracked AO session.

## Tests

```sh
python3 -m pytest tests/ -m "not live"   # everything (252 tests)
python3 -m pytest tests/ -m smoke        # S1 + live canary (skips unless enrolled)
python3 -m pytest tests/ -m live         # acpx canary only
```

Markers mirror spec §9: `smoke`, `unit`, `integration`, `live`.
Integration tests use real `git`, real SQLite, disposable repos,
`FakeClock` for controlled time and `FakeRunner` — a provider double that
persists on disk so it survives simulated coordinator restarts. The acpx
adapter is covered by unit tests against a fake `acpx` binary plus
integration tests with real processes (I1 account isolation). The `live`
canary needs `SCOPEPILOT_LIVE_CANARY=1` and
`SCOPEPILOT_LIVE_ACPX_PROFILE=<enrolled profile dir>`; it skips otherwise.

## Not done / caveats

- The Orchestrator.inc (AO) integration covers `ao enable|status|spawn-worker|disable`
  against AO 0.15.6, but the supervised `AoRunner` backend handoff is still
  pending: `run start` does not dispatch `ao` tasks; spawn them explicitly
  with `ao spawn-worker`.
- Verifier executes checks as the current uid with a scrubbed env
  (recorded shortcut) — needs `setpriv`/`bwrap` + no-network before live.
- Live release evidence (real accounts, second-workstation AO handoff,
  canaries, provider-verified assurance) is pending by design — it needs
  credentials, not more code.
- Distributed scheduling, dashboards, transcript sync and provider
  failover are out of scope per the spec.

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
  runners.py    Runner protocol, FakeRunner, LocalRunner, AcpxRunner
  sandbox.py    D-12 rootless bwrap worker sandbox (uid 1500, empty rootfs)
  readiness.py  S2 probes: adapter/AO versions, backend readiness, canary
  cli.py        `scopepilot` command
tests/          helpers.py + S/U/I/D test files
```
