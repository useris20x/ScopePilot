# ScopePilot

A local coordinator that orchestrates coding agents (PM, Architect,
Worker, Critic) against an approved project goal — and only lets work
ship after it passes independent, versioned gates.

The contract it implements is [`Technical_Specification.md`](Technical_Specification.md)
(which names the system "Goalweave"). Status: **all four spec increments
implemented at engineering-evidence level — 516 tests (514 non-live plus
two `live`-marked canaries), covering S1/S2, U1–U3, I1–I4/I6/I8, the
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

## Use ScopePilot with Orchestrator.inc workers

AO 0.15.6 is the WORKER RUNTIME ONLY: ScopePilot launches supervised AO
worker sessions while staying the system of record for contracts,
dispatch, verification, gates and publish. There is no orchestrator
mode — ScopePilot never writes AO project config (the old
`ao enable`/`ao disable` surface and the packaged rules template are
gone). ScopePilot workers spawned this way appear as ordinary AO
sessions in their AO project. Requires the `ao` CLI (0.15.6 verified;
set `AO_BIN` to point at a different binary — tests use a fake).

```sh
# cross-check recorded attempts against live AO sessions (read-only)
python3 -m scopepilot --data-dir .scopepilot ao status my-project

# spawn a supervised AO worker for a reserved ao-backend attempt
python3 -m scopepilot --data-dir .scopepilot ao spawn-worker ATTEMPT_ID

# operator resolution for a quarantined or spawn-lock-held attempt
python3 -m scopepilot --data-dir .scopepilot ao resolve ATTEMPT_ID --session SESSION_ID
python3 -m scopepilot --data-dir .scopepilot ao resolve ATTEMPT_ID --none
```

- `ao spawn-worker` maps a reserved `ao`-backend attempt with a current
  fence to `ao spawn --project P --kind worker --harness H --branch
  scopepilot/<attempt>/<base12> --base scopepilot/<attempt>-base
  --name N --prompt <packet> --account <id>`. The attempt's verified
  base ref is materialized first in the declared AO project repository
  (`projects.policy["ao_repo_path"]`), and `--account` is exactly the
  reserved account's enrolled `credential_ref` — AO 0.15.6 documents
  per-session account binding for `claude-code`/`codex` only, so every
  other harness is refused before spawn. Spawn stdout is never parsed:
  the session id binds only from a post-spawn `ao session ls` diff
  against a persisted pre-spawn snapshot — exactly ONE NEW live session
  on the attempt's dedicated branch running the bound harness. Zero or
  multiple new matches, an unreachable listing or a post-exec spawn
  failure quarantines the attempt holding its slots.
- `ao status` runs a read-only `ao session ls` and cross-checks it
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
`legacy_unknown`: `ao status` reports it with a count and the operator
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
python3 -m pytest tests/ -m "not live"   # everything (514 tests)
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

## Not done / caveats

- The Orchestrator.inc (AO) integration covers `ao status|spawn-worker|resolve`
  against AO 0.15.6, but a supervised `AoRunner` backend handoff is still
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
