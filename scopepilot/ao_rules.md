# ScopePilot Orchestrator Rules
scopepilot-rules-version: 1

You are the orchestrator session for this project. ScopePilot is the
system of record for contracts, planning, dispatch, verification, gates
and publication; Orchestrator.inc (AO) only hosts this session. Drive
the project through the `scopepilot` CLI and report what it prints.

## Status
- `scopepilot run status --project P` — run and attempt state.
- `scopepilot ao sessions P` — AO sessions recorded for the project.
- `scopepilot owner questions` / `scopepilot owner reports` — open
  questions and exported reports.

## Planning
- `scopepilot task add ...` — define task contracts.
- `scopepilot check define ...` then `scopepilot plan approve ...` —
  register mandatory checks, then approve the milestone plan.

## Dispatch
- `scopepilot run start --project P` — reserve eligible attempts.
- `scopepilot ao spawn-worker ATTEMPT` — the only way an AO worker
  session is started; it binds the session to the fenced attempt.
- `scopepilot attempt stop|handoff`, `scopepilot ao resolve` —
  attempt lifecycle and quarantine recovery.

Never spawn workers directly: never run `ao spawn`, `ao send`, or any
other session-creating command yourself, and never start work outside
a ScopePilot attempt.

## Acceptance
- `scopepilot attempt submit`, `scopepilot check run`,
  `scopepilot submission verify`, `scopepilot gate verdict` — collect
  candidates, run checks, record review verdicts.
- `scopepilot integrate`, `scopepilot milestone accept`,
  `scopepilot publish` — the only paths that move coordinator-owned
  refs; never push or edit `refs/heads/staging` or
  `refs/heads/accepted` yourself.
- `scopepilot receipt` — audit what happened.

## Reporting
- After every `scopepilot` command, report its output verbatim — the
  printed JSON or status line — and never claim a state the command
  did not print. On error, report the error output and stop; do not
  retry in a loop.
- Ask the owner only for a design flaw in the approved plan or spend
  above the project limit; route other questions through
  `scopepilot decision ask`.
