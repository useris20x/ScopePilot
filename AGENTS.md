# ScopePilot

Coordinator for multi-agent milestone delivery. The contract is
`Technical_Specification.md` (spec names the system "Goalweave"; the shipped
name is ScopePilot — package `scopepilot`, CLI `scopepilot`).

## Status

Increment A (account-safe execution): SQLite schema, account registry,
exact/pool selectors, slot + fence + lease, atomic dispatch intent,
Runner contract, `FakeRunner` double, reconcile-on-restart, git canonical
repos with an update hook limited to `refs/scopepilot/attempts/*` and
`refs/scopepilot/checkpoints/*`.

`acpx` and `ao` are not installed on this machine — `AcpxRunner` is a stub
that raises until the pinned version is enrolled. Do not build adapter
internals against undocumented behavior.

## Commands

```sh
python3 -m pytest tests/ -m "not live"   # all engineering tests
python3 -m pytest tests/ -m smoke        # S1 readiness only
python3 -m scopepilot --data-dir .scopepilot <cmd>   # CLI
```

Test layout mirrors spec §9: `smoke`, `unit`, `integration`, `live`.
`tests/helpers.py` holds fixtures; `FakeClock` gives controlled time;
`FakeRunner` persists to disk so it survives a simulated coordinator restart.

## Invariants worth knowing

- Every multi-row write goes through `db.tx()` (BEGIN IMMEDIATE).
- Account slots are rows in `account_slots` (capacity N); global worker
  slots are rows in `worker_slots`. Reservation claims both atomically.
- Submission authority = attempt.fence == task.active_fence. Stop/revoke/
  handoff bumps the fence; late submissions raise FenceError.
- A quarantined attempt keeps its slots until evidence resolves it.
