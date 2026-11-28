# Testing strategy

| Layer | Placement and responsibility |
| --- | --- |
| Smoke | First build, import, executable, or service-health check. Tag or document the command in the selected framework. |
| Unit | `tests/unit/` · behavior and failure boundaries of individual components. |
| Integration | `tests/integration/` · real storage, service or process boundaries as needed by the criterion. |
| End to end | `tests/e2e/` · the user journey on the exact staged integration SHA. |
| Live readiness | Separate authenticated acpx and AO probes for supported profiles. Record real results before advertising readiness. |

For each mandatory check, register an ID, criterion, version, exact argument vector, dependency or verifier image, approved input data, limits, and expected result in `checks/`. The coordinator pins the reviewed definitions and trusted fixtures outside the worker-writable checkout or resolves them from an independently approved immutable revision. Worker-authored tests can supplement that evidence.

Include at least one negative case for the first critical criterion when feasible. Record baseline failures and their expected reason before implementation. Use representative, authorized inputs for acceptance. Test doubles are allowed for isolated engineering tests when the test strategy permits them. Label them clearly and use live integrations or representative authorized data where required by the brief.

The verifier records the exact SHA, recipe version, environment, input digest, observed result, and redacted artifacts. An unavailable mandatory check leaves its gate held.
