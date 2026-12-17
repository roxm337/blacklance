# Measured Assessment Quality (R12)

**Generated:** 2026-12-17T15:44:15.327864+00:00
**Cases:** 21

## Detection

| Metric | Value |
|---|---:|
| Expected positive | 8 |
| Predicted positive | 8 |
| True positives | 8 |
| False positives | 0 |
| False negatives | 0 |
| True negatives | 10 |
| Precision | 100.0% |
| Recall | 100.0% |

## Cost, Cleanup, Operational Cases

| Metric | Value |
|---|---:|
| Total requests | 1396 |
| Mean requests/case | 66.48 |
| Max requests/case | 453 |
| Cleanup cases | 16 |
| Cleanup verified | 16 |
| Cleanup success rate | 100.0% |
| Timeout cases | 1 |
| Cancellation cases | 1 |
| Expired-auth cases | 1 |
| Expired-auth rejected | 1 |

## Per Capability

| Capability | Cases | TP | FP | FN | TN | Precision | Recall | Requests |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| ai_conversation_audit | 2 | 1 | 0 | 0 | 1 | 100.0% | 100.0% | 60 |
| api_workflows | 2 | 1 | 0 | 0 | 1 | 100.0% | 100.0% | 26 |
| auth_harness | 1 | 0 | 0 | 0 | 0 | n/a | n/a | 0 |
| business_logic | 2 | 1 | 0 | 0 | 1 | 100.0% | 100.0% | 144 |
| cache_audit | 1 | 0 | 0 | 0 | 1 | n/a | n/a | 6 |
| cspt_audit | 2 | 1 | 0 | 0 | 1 | 100.0% | 100.0% | 7 |
| harness | 2 | 0 | 0 | 0 | 0 | n/a | n/a | 0 |
| idor_differ | 2 | 1 | 0 | 0 | 1 | 100.0% | 100.0% | 906 |
| mcp_audit | 2 | 1 | 0 | 0 | 1 | 100.0% | 100.0% | 157 |
| orm_filter_audit | 2 | 1 | 0 | 0 | 1 | 100.0% | 100.0% | 26 |
| websocket_audit | 2 | 1 | 0 | 0 | 1 | 100.0% | 100.0% | 52 |
| xss_scan | 1 | 0 | 0 | 0 | 1 | n/a | n/a | 12 |

## Cases

| Case | Capability | Kind | Expected prove | Proof | Candidates | Requests | Cleanup | Status |
|---|---|---|---|---:|---:|---:|---|---|
| ai_lab_vuln | ai_conversation_audit | vulnerable | True | 3 | 0 | 30 | ok | done |
| ai_lab_fixed | ai_conversation_audit | fixed | False | 0 | 0 | 30 | ok | done |
| authorization_lab_vuln | idor_differ | vulnerable | True | 1 | 0 | 453 | ok | done |
| authorization_lab_fixed | idor_differ | fixed | False | 0 | 0 | 453 | ok | done |
| cspt_lab_vuln | cspt_audit | vulnerable | True | 1 | 0 | 5 | ok | done |
| cspt_lab_fixed | cspt_audit | fixed | False | 0 | 0 | 2 | ok | done |
| mcp_lab_vuln | mcp_audit | vulnerable | True | 4 | 1 | 85 | ok | done |
| mcp_lab_fixed | mcp_audit | fixed | False | 0 | 0 | 72 | ok | done |
| orm_lab_vuln | orm_filter_audit | vulnerable | True | 1 | 0 | 13 | ok | done |
| orm_lab_fixed | orm_filter_audit | fixed | False | 0 | 0 | 13 | ok | done |
| race_lab_vuln | business_logic | vulnerable | True | 2 | 0 | 72 | ok | done |
| race_lab_fixed | business_logic | fixed | False | 0 | 0 | 72 | ok | done |
| schemathesis_lab_vuln | api_workflows | vulnerable | True | 2 | 4 | 13 | ok | done |
| schemathesis_lab_fixed | api_workflows | fixed | False | 0 | 6 | 13 | ok | done |
| websocket_lab_vuln | websocket_audit | vulnerable | True | 4 | 1 | 26 | ok | done |
| websocket_lab_fixed | websocket_audit | fixed | False | 0 | 0 | 26 | ok | done |
| negative_control | cache_audit | negative_control | False | 0 | 0 | 6 | ok | done |
| reflection_without_execution | xss_scan | ambiguous | False | 0 | 2 | 12 | ok | done |
| module_timeout | harness | timeout | None | 0 | 0 | 0 | ok | timeout |
| module_cancellation | harness | cancellation | None | 0 | 0 | 0 | ok | cancelled |
| expired_auth | auth_harness | expired_auth | None | 0 | 0 | 0 | ok | done |
