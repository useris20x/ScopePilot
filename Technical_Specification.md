# Goalweave · MVP technical specification

**Status** — Proposed implementation and release acceptance contract  
**Version** — 1.0 · 28 November 2026  
**Audience** — Coordinator engineers, account administrators, and supervised-run operators

## 1. Objective and release demonstration

Goalweave coordinates coding agents against an approved project goal. It uses **acpx for unattended execution** and **Orchestrator.inc (AO) for supervised execution**. A Python coordinator owns scheduling, decision history, verification and Git promotion. The system must demonstrate that multiple agents can deliver one working milestone, that tasks stay aligned with the milestone, and that a blocked task leaves unrelated work runnable.

The MVP uses one coordinator host, SQLite, one Git repository per project, and up to two concurrent worker execution slots. An AO operator can work on a separate workstation with an isolated account profile and an authorized Git transfer path. Use separate Claude PM and Architect sessions, two Worker executions, and fresh Codex Critic sessions. The live release must exercise two independently authorized accounts for one harness and a real acpx-to-AO handoff. The earlier serial pilot can inform report formats and role instructions. Live readiness and account isolation require their own evidence.

**Release scenario.** Users can add two distinct notes and retrieve both after a fresh process starts. One worker implements the save path. A second implements retrieval against a staged revision containing the save path. The complete journey must pass on the exact SHA published to the accepted branch. The release also shows that a task blocked on an owner decision releases a scarce account slot when execution stops, and that a green task suite with a failed integrated journey holds milestone publication.

Distributed scheduling, a custom dashboard, transcript synchronization, and general-purpose provider failover are outside the MVP.

## 2. Components and authority

| Component | Responsibility and boundary |
| --- | --- |
| Python coordinator | Owns approved plans, task contracts, dependencies, decisions, dispatch, leases, evidence indexing, Git staging, and publication. Exposes a local operator CLI and uses transactional SQLite state. |
| acpx adapter | Runs unattended PM, Architect, Worker, and Critic attempts under approved identities. Captures backend status, structured role artifacts, and session references. |
| Orchestrator.inc adapter | Supports supervised work through the local AO desktop daemon and an authenticated operator. Returns an AO session reference, candidate SHA, and worker report to the coordinator. |
| Git and verifier | Git stores immutable revisions and promotion records. A trusted verifier runs approved checks in a clean environment and binds results to a revision. |
| Account administrator | Enrolls and verifies provider profiles, grants project and role access, defines capacity and assurance requirements, and drains or revokes accounts. |
| Human project owner | Approves the project goal, delegation boundaries, spend limits, and any subsequent decision outside the delegated scope. |

An attempt has one execution owner and one backend. A handoff creates a successor attempt under a new fence. Only the coordinator can write staging and accepted refs. Agents return structured requests and decisions to the coordinator, which validates caller, subject, authority, and current revision before changing state. Repository content, provider output, and worker reports are inputs to validate. They cannot grant authority or launch jobs.

## 3. Role contracts and control of goal drift

| Role | Required output | Decision authority |
| --- | --- | --- |
| PM · Claude via acpx | Milestone outcome, measurable user journey, exclusions, budget, delegation, and final acceptance decision tied to evidence | Product tradeoffs inside the approved goal, spend and business constraints. Escalates changes beyond those boundaries to the owner. |
| Architect · Claude via acpx | Versioned task batch, outcome-to-task mapping, dependencies, interfaces, check coverage and first runnable slice | Designs and splits work within the milestone. Resolves technical questions and proposes changes to criteria or scope. Owns technical lead duties in the MVP. |
| Worker · approved harness via acpx or AO | Candidate commit, criterion-to-evidence mapping, assumptions, deviations, skipped optional checks, and known issues | Implementation choices inside the task contract. Can recommend scope or check changes through the decision process. |
| Critic · Codex via acpx | Structured verdict with an explicit subject, criterion coverage, and findings | Evaluates plans, task candidates, and integrated milestones. Escalates disputed findings through the review process. |
| AO supervisor | Verified launch, session binding, bounded operator decisions and candidate submission | Exercises the same task authority as the worker. Escalates decisions using the same rules. |

### 3.1 Versioned task contracts

Persist the chain **goal revision → milestone outcome → task revision → criterion → required check → evidence on a SHA**. Every milestone outcome must have an integrated check. Every task must contribute to an outcome or unblock a named dependency. For each task, record:

- IDs and revisions of the goal, milestone and task, plus why the task exists and which outcome or dependency it serves.
- Observable acceptance criteria and approved check IDs. Include negative or regression cases where they establish the required behavior.
- Dependency IDs, required staged revisions or interfaces, and the attempt's assigned base SHA.
- Allowed paths, explicit exclusions, permitted interface and dependency changes, and delegated choices.
- Approved account selector, backend permissions, risk, time budget, review and repair limits, and a diff-size threshold.
- Required deliverables, report format, and questions already resolved.

Validate references before dispatch. Reject cycles, cross-project dependencies and tasks with no outcome or dependency mapping. The coordinator compares the submitted diff against the approved base and scope, including additions, deletions, renames, dependency manifests and protected verification files. Human-readable scope rules are part of Critic review. Machine-enforceable rules run before the Critic.

A Worker may proceed with a permitted implementation choice and record it. Unrelated improvements go to the backlog. An out-of-scope edit, public interface change, or new dependency needs the designated decision owner unless approved in the packet. A change to the goal, criteria, mandatory checks or task scope creates a new approved revision. Invalidate affected verdicts and evidence bindings and hold or fence superseded work. Unaffected work keeps its authorization. Worker changes to tests in the application repository cannot replace the approved reference checks.

## 4. Decisions, deadlines and retries

| Decision class | Owner | Behavior while pending |
| --- | --- | --- |
| Implementation choice within explicit delegation | Worker | Proceed and log the choice. |
| Technical tradeoff inside approved scope | Architect | Apply an already authorized reversible default immediately or at the recorded deadline. Block dependent work if authority or a valid default is missing. |
| Product tradeoff within the approved milestone and budget | PM | Same rule. Record user-visible consequences and preserve already cleared work. |
| Change beyond approved goal, budget, external permissions, or delegated authority | Human project owner | Hold the dependent work until an attributable answer arrives. |

Each question records the decision class, authority reference, owner, options, recommendation, effects, deadline, affected task IDs, and the condition for resumption. For a deadline-based default, verify that the current scope and authority still permit it before applying it. A late answer becomes a new decision against the current revision. Revalidate the task contract and base before resuming a paused attempt. Resume through a successor attempt from a verified checkpoint if the original execution was stopped and fenced.

**Proposed MVP defaults.** The owner may set different values in the project policy before a run. Store the effective policy revision with each run.

| Control | Default and exhaustion behavior |
| --- | --- |
| Initial planning | One shared 300-second wall-clock budget from first planning activity. Queueing, PM, Architect and Critic time count. Pass and enqueue eligible work in one transaction. On expiry, hold unreviewed work. Allow one explicitly scheduled follow-up window against the current plan, then defer with a recorded blocker. |
| Replan on materially new evidence | Up to 30 seconds of planning per event. Deduplicate by persisted event ID. Any changed plan slice must clear review before dispatch under the new revision. |
| Worker | 15 minutes of wall-clock execution per attempt, one initial implementation plus up to two repairs per task revision. On exhaustion, the Architect chooses a justified rescope, deferral or closure without delivery. A new revision consumes the remaining milestone budget and requires a reason. |
| Critic | 120 seconds of execution per verdict, bounded by any remaining parent deadline. One fresh retry for an inconclusive review on the same subject and revision. A materially changed subject requires a new review and still consumes the milestone budget. |
| Disputed blocker | One written counterevidence submission and one fresh adjudication of the disputed finding. An unresolved mandatory criterion stays held. |
| Exceptional review extension | At most one per task or milestone gate. The PM records the reason, authorized owner, extra review count of one, and deadline. The coordinator rejects new critic dispatches once the allowance is used. |
| Change size | Review change size against a default threshold of 300 changed lines. Include added and deleted lines. Approved generated artifacts are accounted for separately. Exceeding the threshold routes to the Architect for splitting or a recorded exception. Ordinary nonblocking findings do not restart the clock. |

Reserve expected usage against the project budget before dispatch. Record actual usage or `unknown` after collection. Any spend beyond approved authority requires the owner. A paused job keeps its scheduling slot until execution is confirmed stopped and write authority is fenced. A quarantined slot remains unavailable while execution is uncertain. Independent eligible jobs can use other free slots. A stopped exact-account job releases that account slot so another authorized job can use it.

## 5. Critic and quality gates

Use a fresh, read-only Codex session for each review or adjudication. Provide the approved subject, relevant criteria, trusted evidence, scoped diff or plan, and previous findings where applicable. Use the Worker report as an index into the evidence. The Critic must confirm each mandatory criterion against a check result, artifact or traceable observation. The coordinator independently enforces objective gates before consuming the verdict.

| Review gate | Subject | Required judgment |
| --- | --- | --- |
| Plan | Goal revision, milestone revision and initial or changed task batch digest | Tasks jointly cover the user outcome. Dependencies permit a runnable slice. Checks can detect failure. Scope and decision ownership are explicit. |
| Task | Task revision, assigned base SHA, candidate SHA and evidence manifest digest | Candidate satisfies approved criteria, stays within scope, preserves check integrity and avoids material regressions. |
| Integration | Integration SHA and affected task/evidence revisions | Changes introduced during integration clear affected checks. Require scoped re-review when reconciling a changed target changes the tree relative to the reviewed candidate. |
| Milestone | Original outcome revision, exact staged integration SHA and full journey evidence | User journey and required regressions pass together. PM accepts the outcome on the same evidence and SHA. |

Verdicts use **PASS**, **CHANGES_REQUIRED**, or **INCONCLUSIVE**. Every finding includes criterion or scope rule, severity, evidence reference, observed consequence, clearance condition, and repair owner. A blocker identifies a required gate failure, concrete material regression, or authority violation. Evidence gaps and timeouts use INCONCLUSIVE. Optional improvements go to the backlog. Reject stale SHAs, mismatched subjects, missing required evidence, and verdicts from a prior criteria revision. A verdict identifying a different milestone or review job cannot satisfy the current gate.

### Trusted verification

Store approved check definitions outside the worker-writable tree, or retrieve them from a separately approved immutable revision. A definition specifies criterion ID, version, exact argument vector, fixture and dependency digests, environment image, resource limits, and expected result. Execute candidate code as untrusted input under a separate runtime identity. Give the verifier only the candidate, test inputs, and bounded output. Exclude provider and Git write credentials, privileged service sockets, other workspaces and unneeded network access. Pin trusted test entry points and resolve dependencies through the approved environment.

Bind every result to the candidate or integration SHA, check revision, environment digest, test fixture digest, exit status, redacted log digest, timestamp and runner identity. Missing, failed, timed-out or skipped mandatory checks hold the gate. Worker-local test reports supplement clean verification. The coordinator keeps an immutable evidence manifest per verdict and validates each referenced result.

## 6. Accounts and backend adapters

### 6.1 Enrollment and selection

Maintain separate identifiers for provider, harness, account, project, role, runner, session and attempt. Account records carry alias, authorized owner, credential reference, verification type and time, granted projects and roles, permitted backends, capacity, health, and lifecycle status. Keep credentials in approved isolated profiles or a secret manager. Only the adapter identity has access to its profile. Scope Git candidate publishing separately from provider credentials.

A job specifies an **exact account** or an **authorized named pool**. Filter by project, role, backend, harness, assurance, health, budget and capacity. An exact account waits for that identity. Select a pool member before launch using eligible capacity and a stable tie-breaker. In one write transaction reserve the account slot and applicable global Worker slot, allocate the fence, and persist the dispatch intent. A provider rate limit creates a cooldown and retry record for the bound identity. Any permitted substitution after work starts creates a fresh authorized attempt with an audit reason and checkpoint. Respect provider terms and project data-sharing grants across handoffs.

Use a provider-supported account or organization signal where available and compare it during enrollment and readiness checks. Record the assurance level as provider-verified or operator-attested. Projects requiring provider-verified identity can dispatch only to combinations with that assurance. Treat model self-report as role output. Drain accounts to prevent new dispatch and revoke expired or unauthorized profiles. Fence active attempts when required and recover only verified, authorized evidence.

### 6.2 acpx for unattended execution

- Pin acpx, harness adapters and launch configuration. Use a private home and isolated OS identity, container or VM per account. Bind private login state, keychain and session storage. Start from an allowlisted environment.
- Use a stable absolute checkout path and an attempt-specific session name with a pinned agent command. Keep PM and Architect sessions distinct. Start a fresh Critic session for every verdict and a new session on account reassignment.
- Control configuration precedence at the effective working directory. Project configuration can override global agent and auth settings. Validate the resolved launcher, auth binding, permissions and MCP settings against the enrolled policy at launch. Ensure writable repository content cannot swap those settings during execution.
- Capture JSON or other approved structured output from the pinned adapter. Separate backend status from role output. Verify completion through a validated role artifact and, for Worker work, a candidate SHA. Treat cooperative cancel as a request and verify backend/process termination separately. Enforce runtime restrictions outside acpx where needed.

### 6.3 Orchestrator.inc for supervised execution

Bind each AO host, daemon owner, harness and account profile to a trusted enrollment record. A readiness entry for one harness grants no assurance about other harnesses on the same desktop. Serialize supervised work when the host cannot isolate simultaneous profiles. Recheck the exact installed harness, daemon and auth state before launch. The MVP uses AO's operator UI or its documented CLI, with Goalweave retaining the task gate and evidence record. Confirm installed flags and harness capabilities during enrollment.

1. Record the handoff reason. Stop or fence the acpx attempt and remove its shared-write capability. Confirm shutdown or quarantine its execution slot. An AO successor requires an isolated workspace and a verified checkpoint or the accepted task base. Never share a writable checkout with the prior execution.
2. Create a new fenced AO attempt and supply the task revision, assigned base SHA, optional checkpoint SHA, approved account, checks, decision history, and an internal run reference. Publish a dedicated starting ref or use an authorized Git bundle. Pass only data the AO account may receive.
3. On the enrolled workstation, run `ao status` and `ao agent ls --refresh`. Launch through the UI or the supported `ao spawn` options for the registered project and starting branch. Verify the actual starting SHA before editing. Attach the AO session ID to the pending attempt using the authenticated operator identity and enrolled host mapping.
4. Submit a candidate SHA and a Worker report via Goalweave. Fetch from an authorized attempt ref or bundle, validate base ancestry and scope, check the fence and context, and run normal checks and Codex review. Keep AO interaction history available to the supervisor using a restricted reference.
5. Inspect or stop sessions with supported AO controls when available. Record capabilities per harness. For example, read the adapter catalog before requiring structured Chat for a supervised session.

### 6.4 Runner contract

Implement `start(attempt)`, `inspect(handle)`, `send_answer(handle, decision)`, `cancel(handle)`, and `collect(handle)`. An adapter declares supported operations and whether an operation is delegated to an operator. The start request contains the immutable packet, deadline and fence. Persist dispatch intent before launch and the external handle on acknowledgment. Classify outcomes as `completed`, `needs_decision`, `retryable_failure`, `permanent_failure` or `unknown`. Retrieve a stopped attempt's checkpoint through the candidate submission boundary. A backend exit code is an observation. Approval comes from the coordinator gates.

## 7. State, failure recovery and Git promotion

### 7.1 Durable state and authority

| Record | Minimum fields and constraints |
| --- | --- |
| Project, milestone and plan | Owner, outcome, measurable journey, budget and delegation policy, accepted and staging refs, revisions, plan digest and dependency graph. |
| Task and job | Contract revision, dependency IDs, approved base or base rule, role, selector, risk, check IDs and eligibility state. Jobs and submissions are project-scoped. |
| Attempt, dispatch and lease | Unique job/ordinal, backend and external handle, runner and account IDs, base and checkpoint, immutable packet digest, deadline, slot, monotonic fencing token, heartbeat, and state. Unique active slot per account and per global Worker slot. |
| Decision, review and verification | Exact subject and revision, caller/owner, applicability, evidence manifest and verdict or outcome. Mandatory checks have immutable result references. |
| Promotion, event and receipt | Actor, idempotency key, order, old and new state, applicable fence, expected and destination SHA, evidence digest and final result. Unique successful publication per approved milestone revision and target. |

Use distinct attempt states for queued, reserved, running, waiting for decision, cancelling, stopped, quarantined/unknown, submitted and terminal outcomes. Track task and milestone states separately. A task moves from eligible to verified, then approved, staged and delivered. Keep terminal outcomes such as deferred and closed without delivery explicit. A valid fence and current task revision are required for live submission. Any later promotion uses the durable approval and revalidates its attempt, supersession and revocation status. It does not require retaining the execution slot through review.

An expired heartbeat starts reconciliation. It cannot prove the process stopped. After a launch acknowledgment gap, match the attempt ID, backend handle or run marker, and assigned workspace. Reattach only if ownership is unambiguous. A reservation with evidence that launch never happened can be safely retried. Quarantine ambiguous executions and send them to the operator with the evidence already collected. A fence covers coordinator submissions. The actual repository and credential boundaries enforce write exclusion.

### 7.2 Staging and publication

1. Use isolated runner clones or equivalent boundaries. If using linked Git worktrees, keep coordinator-owned repository metadata outside agent write access. A Worker can publish only to its attempt namespace or submit a bundle through the coordinator.
2. Fetch the submitted commit, check ancestry and allowed changes against the recorded base, run task verification, and obtain the task verdict. Integrate approved changes serially into the milestone staging ref. Dependent jobs can start from the recorded staged SHA.
3. When the staging target moves, construct a fresh integration candidate, rerun affected mandatory checks, and review the new tree as defined in §5. A merge conflict or failed check holds the affected integration and leaves unrelated work eligible.
4. Run the full journey and mandatory milestone checks on the exact staging SHA. Obtain the Critic milestone verdict and PM acceptance against the original outcome. If the accepted branch moved, incorporate its head on staging as appropriate and reverify the new publication candidate.
5. Persist promotion intent with a unique ID, expected old target and approved new SHA. Use compare-and-swap in the coordinator-owned canonical Git repository. Write a unique promotion marker tied to the intent in the same Git ref transaction. Reconcile the expected head, resulting head or history, and marker after interruption. Finish the SQLite record when Git confirms the intent. Retry only when evidence shows it remained unapplied and authorization still holds. Hold inconsistent or ambiguous cases for review. A mirrored remote, if configured, is a separate observable delivery step.
6. Mark a staged task delivered when its accepted changes are included in a verified publication. Mark the milestone delivered after Git confirms publication and the required receipt exists. Retain the integrated SHA, affected task IDs, verification and verdict references, and unresolved optional items.

### 7.3 Gate and recovery invariants

| Transition | Required atomic DB outcome or external evidence |
| --- | --- |
| Plan passes → work eligible | Persist the current plan verdict and enqueue only tasks whose dependencies are staged and whose relevant scope has passed review. |
| Eligible → reserved | Revalidate authorization and remaining budget, reserve slots, and record the attempt and dispatch intent together. |
| Running → waiting for decision | Record the question, affected dependencies and checkpoint policy. Trigger stop when retaining execution would consume capacity during the wait. |
| Stopped → slot reusable | Record termination evidence and remove the prior attempt's submission authority before releasing the lease. Persist the fence increment or terminal fence invalidation in the same transaction. |
| Candidate submitted → verification queued | Validate the live submission authority and commit a submission receipt binding the immutable artifact. Identical retries return the original receipt. Requests that reuse the same idempotency key with different contents fail. |
| Staged → delivered | Verify that the published SHA includes the staged task changes and that publication-level gates reference that SHA. Commit delivery state and the final receipt together after Git reconciliation. |

Treat run and attempt IDs as references. Authenticate local operators through their OS identity or an equivalent authenticated principal and scope each action to the project and role grant. Adapter reports apply only to the bound attempt. Attachment and submission require the current operator grant, account context and fence. Use resource limits on agent and verification processes. Reserve a deadline and an authorized usage allowance even when billing data is delayed. Keep unresolved usage visible against the available allowance until the configured accounting policy resolves it.

## 8. Operator interface and observability

The `goalweave` commands are proposed coordinator interfaces. Use the installed versions' documented commands for acpx and AO.

```text
goalweave account enroll --id claude-team-b --profile profiles/team-b/claude
goalweave account verify --id claude-team-b
goalweave run start --project notes-b --brief brief.md
goalweave run status RUN_ID
goalweave attempt handoff ATTEMPT_ID --backend ao --reason "Supervisor review"
goalweave attempt attach AO_ATTEMPT --external-session SESSION_ID
goalweave attempt submit AO_ATTEMPT --candidate GIT_SHA --report report.json
goalweave decision answer QUESTION_ID --text "Keep the single-user scope"
goalweave receipt show RUN_ID
```

Status shows current outcome, runnable and held tasks, the blocker and next owner, decision and review deadlines, occupied and quarantined slots, attempt and review allowance, and staging and accepted SHAs. Produce a first-action receipt when a meaningful milestone action is observable, and a final receipt with the demonstrated outcome, exact revision, release evidence, and remaining gaps. Record policy or privilege changes, redacted backend status, provider account alias and assurance, and usage attribution. Keep operational logs and transcript references access-controlled. Retain the database, Git refs and evidence artifacts together in backups and prove recovery before release.

## 9. Acceptance tests

Use `pytest` markers `smoke`, `unit`, `integration`, and `live`. Store deterministic faults and provider doubles in test fixtures. Use actual processes, SQLite, disposable Git repositories and controlled time for integration tests. CI fixtures supply engineering evidence. The live release supplies evidence for authenticated providers and the real supervised workflow. Mark credentialed smoke checks with both `smoke` and `live`.

| ID | Test | Pass condition |
| --- | --- | --- |
| S1 | Start from an empty DB, run migrations twice, verify repository and artifact permissions | Schema is stable and only expected identities can write. |
| S2 | Probe pinned adapter and AO readiness using the exact release profiles | Versions, backend readiness, authenticated canary and account assurance are recorded. |
| U1 | Exact and pool selection, capacity, cooldown, grants and revocation | Deterministic eligible routing. Exact selection cannot fall back silently. |
| U2 | Check revision, worker report and verdict subject validation | Stale SHA, wrong milestone/task, missing criterion or missing check cannot clear a gate. |
| U3 | Deadline, approved default and review allowance boundaries across restart | Deadline and counters persist. Only authorized defaults execute. Duplicate replan events and late verdicts cannot reopen exhausted gates. |
| I1 | Two same-harness accounts run separate projects concurrently | Correct identities and independent capacity. Neither sees the other account's workspace, sessions, canary secrets or candidate namespace. |
| I2 | Race two schedulers for one account slot, kill the coordinator before launch acknowledgment | At most one launch. Restart reattaches or holds ambiguous work. Unrelated slots remain available. |
| I3 | Kill the coordinator between Git update and SQLite acknowledgment; move target during review | One verified promotion record. Stale compare-and-swap fails. Ambiguous state is held. |
| I4 | Worker returns constant note IDs, then weakens its own test | Trusted distinct-ID check still fails. Corrected candidate passes ID and fresh-process retrieval checks. |
| I5 | Pause a job for an owner decision while independent work needs the exact same account with capacity one | Once the prior execution stops, the slot is reusable. Old fence fails on late submission. Only dependent work resumes after resolution. |
| I6 | Hand off a partial acpx attempt to AO and submit stale and valid results | Old authority is fenced. Verified AO result uses the same QA gates. One final publication occurs. |
| I7 | Task checks pass but combined save/reopen journey fails, then omit persistence from a proposed plan | Failed journey holds publication. Plan review identifies missing outcome coverage. |
| I8 | Force login expiry, rate limit and revocation | Bound jobs hold or cool down as configured. No unauthorized account switch. |
| I9 | Override repository-local launcher/auth settings or tamper with checks; attempt direct write to accepted ref | Unauthorized launcher settings are rejected, trusted verification persists, other credentials stay inaccessible, direct accepted-ref write fails. |
| I10 | Dispute a blocker and submit the same review for the wrong subject | Recorded counterevidence gets one fresh adjudication. Wrong subject is rejected. Required evidence still controls acceptance. |
| I11 | Restore coordinator DB, Git and evidence from a backup with a pending attempt | Reconciliation preserves the last known publication and recovers or holds the pending attempt under the original fence. |

### Live release evidence

- Run real Claude PM and Architect turns in separate acpx sessions, two live Worker executions using a pinned supported adapter combination such as Devin or OpenCode, and fresh Codex plan, task and milestone reviews. Include the actual AO handoff as one of the Worker executions or a successor to it.
- Run jobs pinned to two independently authorized accounts for the same harness. Capture the configured assurance for each and repeat one after runner restart. If the project requires provider verification, attestations alone leave that release criterion pending.
- For every advertised account/harness/backend combination, record a successful authenticated canary in the exact configuration. Complete a small real job for each advertised unattended combination and an observable supervised turn for each advertised AO combination. Keep untested combinations unavailable.
- Deliver the notes feature through two staged Worker contributions. Run the integrated journey in a fresh process, demonstrate independent progress during a block, and capture first-action and final receipts. Record release versions, check commands, redacted evidence, account aliases, assurance, review findings, and the final promotion record. A required failure leaves release approval pending.

## 10. Build sequence

| Increment | Deliverables | Exit demonstration |
| --- | --- | --- |
| A · Account-safe execution | Account registry, grants, isolated profiles, attempt leases, one acpx adapter and candidate Git boundary | Authenticated same-harness accounts, pinned selection, no silent fallback, and concurrent slot race resolved. |
| B · Goal-aligned delivery | Versioned goal/task contracts, role sessions, decision defaults, Critic gates, trusted checks and receipts | Out-of-scope work routed correctly, weak candidate test rejected, valid repair approved. |
| C · Supervision and recovery | AO enrollment and handoff, pause/checkpoint, stale-fence handling, durable promotion reconciliation | Real AO handoff through the same gate, same-account anti-stall test, and interrupted promotion recovery. |
| D · End-to-end release | Second Worker execution, staged dependency handoff, integrated journey, PM acceptance, live capability matrix and backup recovery | Exact published SHA delivers the agreed notes outcome. Required tests and live evidence pass. |

## Appendix · Example artifact bindings

The examples show the fields used to join role output to coordinator state. SHA and digest placeholders represent full identifiers in actual artifacts.

```json
{
  "schema_version": 1,
  "project_id": "notes-b",
  "goal_revision": "G1-r1",
  "milestone_revision": "M1-r1",
  "milestone_outcome_id": "O-notes-persist",
  "task_revision": "T-save-r2",
  "base_sha": "<assigned commit SHA>",
  "criterion_ids": ["AC-distinct-ids"],
  "mandatory_checks": ["notes.distinct-ids@1"],
  "allowed_paths": ["src/notes/storage.py", "tests/test_storage.py"],
  "dependencies": [],
  "account_selector": {"mode": "exact", "id": "worker-team-b"}
}
```

```json
{
  "schema_version": 1,
  "review_job_id": "R42",
  "gate": "task",
  "project_id": "notes-b",
  "subject_revision": "T-save-r2",
  "base_sha": "<assigned commit SHA>",
  "candidate_sha": "<submitted commit SHA>",
  "evidence_manifest_digest": "<manifest digest>",
  "verdict": "PASS",
  "criterion_evidence": {"AC-distinct-ids": ["check-result-347"]},
  "findings": []
}
```

The Worker report names the task revision and candidate SHA and maps criteria to observed behavior and supplied evidence. The verifier generates authoritative check result IDs. A tampered report cannot create a valid result ID or change a recorded exit status.

## Product references

- acpx configuration precedence and auth settings. [Configuration](https://acpx.sh/config.html)
- acpx session keys, cancellation and runtime permission boundaries. [Sessions](https://acpx.sh/sessions.html) · [Session control](https://acpx.sh/session-control.html) · [Permissions](https://acpx.sh/permissions.html)
- acpx harness launch profiles. [Agent registry](https://acpx.sh/agents.html)
- Orchestrator.inc desktop daemon CLI and harness capabilities. [CLI reference](https://docs.orchestrator.inc/cli/) · [Agent adapters](https://docs.orchestrator.inc/plugins/agents/)
- Git expected-old-value ref updates and linked-worktree behavior. [git-update-ref](https://git-scm.com/docs/git-update-ref) · [git-worktree](https://git-scm.com/docs/git-worktree)

The referenced documentation describes product interfaces. Release support is determined by the pinned installations and the live acceptance results.
