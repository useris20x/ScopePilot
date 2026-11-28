# Validation and release

1. **Plan review.** Fresh Codex Critic checks that tasks and checks cover the approved outcome, that dependencies are valid, and that a first slice can run.
2. **Task verification and review.** The coordinator binds the candidate to its task revision and assigned base, checks scope, and invokes trusted verification. Critic evaluates the exact candidate against mandatory criteria. A stale or mismatched verdict does not clear the gate.
3. **Staging.** Integrate approved changes in the coordinator-owned staging ref. Rerun affected checks after integration. Review any changed resulting tree as required by the approved policy.
4. **Milestone validation.** Run the original user journey on the staged integration SHA, including required regressions and live checks. The Critic records its verdict and the PM records acceptance on that same SHA. If the integrated journey fails, the milestone stays open even if every task check passed.
5. **Publication and delivery.** Coordinator verifies the expected head and records Git promotion. Record the accepted SHA and final receipt. If the project promises delivery to a remote or environment, verify that target separately before claiming that outcome.

## Acceptance record template

| Field | Required record |
| --- | --- |
| Outcome | Goal revision, milestone revision and acceptance owner |
| Candidate | Canonical repository, expected target head and verified integration SHA |
| Results | Required check/version pairs, evidence manifest and integrated journey result |
| Approval | Critic review ID, PM acceptance and owner approval where required |
| Delivery | Promotion ID, published SHA, target confirmation and remaining gaps |
