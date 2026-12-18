# Measured Assessment Quality (R12)

**Generated:** 2026-12-18T13:25:34.234747+00:00
**Cases:** 25

## Detection

| Metric | Value |
|---|---:|
| Expected positive | 10 |
| Predicted positive | 10 |
| True positives | 10 |
| False positives | 0 |
| False negatives | 0 |
| True negatives | 12 |
| Precision | 100.0% |
| Recall | 100.0% |

## Cost, Cleanup, Operational Cases

| Metric | Value |
|---|---:|
| Total requests | 1414 |
| Mean requests/case | 56.56 |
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
| auth.jwt.none_alg | 2 | 1 | 0 | 0 | 1 | 100.0% | 100.0% | 8 |
| auth_harness | 1 | 0 | 0 | 0 | 0 | n/a | n/a | 0 |
| business_logic | 2 | 1 | 0 | 0 | 1 | 100.0% | 100.0% | 144 |
| cache_audit | 1 | 0 | 0 | 0 | 1 | n/a | n/a | 6 |
| cspt_audit | 2 | 1 | 0 | 0 | 1 | 100.0% | 100.0% | 7 |
| harness | 2 | 0 | 0 | 0 | 0 | n/a | n/a | 0 |
| idor_differ | 2 | 1 | 0 | 0 | 1 | 100.0% | 100.0% | 906 |
| mcp_audit | 2 | 1 | 0 | 0 | 1 | 100.0% | 100.0% | 157 |
| orm_filter_audit | 2 | 1 | 0 | 0 | 1 | 100.0% | 100.0% | 26 |
| stored_xss | 2 | 1 | 0 | 0 | 1 | 100.0% | 100.0% | 10 |
| websocket_audit | 2 | 1 | 0 | 0 | 1 | 100.0% | 100.0% | 52 |
| xss_scan | 1 | 0 | 0 | 0 | 1 | n/a | n/a | 12 |

## Cases

| Case | Capability | Kind | Expected prove | Proof | Candidates | Requests | Cleanup | Status |
|---|---|---|---|---:|---:|---:|---|---|
| ai_lab_vuln | ai_conversation_audit | vulnerable | True | 3 | 0 | 30 | ok | done |
| ai_lab_fixed | ai_conversation_audit | fixed | False | 0 | 0 | 30 | ok | done |
| authorization_lab_vuln | idor_differ | vulnerable | True | 1 | 0 | 453 | ok | done |
| authorization_lab_fixed | idor_differ | fixed | False | 0 | 0 | 453 | ok | done |
| causal_lab_vuln | auth.jwt.none_alg | vulnerable | True | 1 | 0 | 4 | ok | ExecutionReport(ran=[EdgeOutcome(edge=AttackEdge(source_id='u', target_id='v', edge_type='exploit', action_id='auth.jwt.detect', likelihood=0.6, impact=0.4, attrs={}), action_id='auth.jwt.detect', status='ran', finding_id='', confidence='CONFIRMED', impact='', detail='observation recorded; no vulnerability proven', evidence={}), EdgeOutcome(edge=AttackEdge(source_id='v', target_id='g', edge_type='escalate', action_id='auth.jwt.none_alg', likelihood=0.6, impact=0.95, attrs={}), action_id='auth.jwt.none_alg', status='ran', finding_id='FINDING-0001', confidence='CONFIRMED', impact='', detail='', evidence={'jwt_none_alg': {'anonymous': {'status': 401, 'body_preview': '{"error":"unauthorized"}'}, 'original': {'status': 200, 'body_preview': '{"role":"admin","access":"granted","marker":"LAB-ADMIN-OK"}'}, 'forged': {'status': 200, 'body_preview': '{"role":"admin","access":"granted","marker":"LAB-ADMIN-OK"}'}}})], blocked=[], skipped=[], unarmable=[]) |
| causal_lab_fixed | auth.jwt.none_alg | fixed | False | 0 | 0 | 4 | ok | ExecutionReport(ran=[EdgeOutcome(edge=AttackEdge(source_id='u', target_id='v', edge_type='exploit', action_id='auth.jwt.detect', likelihood=0.6, impact=0.4, attrs={}), action_id='auth.jwt.detect', status='ran', finding_id='', confidence='CONFIRMED', impact='', detail='observation recorded; no vulnerability proven', evidence={})], blocked=[], skipped=[EdgeOutcome(edge=AttackEdge(source_id='v', target_id='g', edge_type='escalate', action_id='auth.jwt.none_alg', likelihood=0.6, impact=0.95, attrs={}), action_id='auth.jwt.none_alg', status='skipped', finding_id='', confidence='TENTATIVE', impact='', detail='alg=none token rejected (differential replay)', evidence={})], unarmable=[]) |
| cspt_lab_vuln | cspt_audit | vulnerable | True | 1 | 0 | 5 | ok | done |
| cspt_lab_fixed | cspt_audit | fixed | False | 0 | 0 | 2 | ok | done |
| mcp_lab_vuln | mcp_audit | vulnerable | True | 4 | 1 | 85 | ok | done |
| mcp_lab_fixed | mcp_audit | fixed | False | 0 | 0 | 72 | ok | done |
| orm_lab_vuln | orm_filter_audit | vulnerable | True | 1 | 0 | 13 | ok | done |
| orm_lab_fixed | orm_filter_audit | fixed | False | 0 | 0 | 13 | ok | done |
| race_lab_vuln | business_logic | vulnerable | True | 2 | 0 | 72 | ok | done |
| race_lab_fixed | business_logic | fixed | False | 0 | 0 | 72 | ok | done |
| schemathesis_lab_vuln | api_workflows | vulnerable | True | 3 | 3 | 13 | ok | done |
| schemathesis_lab_fixed | api_workflows | fixed | False | 0 | 6 | 13 | ok | done |
| stored_xss_lab_vuln | stored_xss | vulnerable | True | 1 | 0 | 2 | ok | done |
| stored_xss_lab_fixed | stored_xss | fixed | False | 0 | 0 | 8 | ok | done |
| websocket_lab_vuln | websocket_audit | vulnerable | True | 4 | 1 | 26 | ok | done |
| websocket_lab_fixed | websocket_audit | fixed | False | 0 | 0 | 26 | ok | done |
| negative_control | cache_audit | negative_control | False | 0 | 0 | 6 | ok | done |
| reflection_without_execution | xss_scan | ambiguous | False | 0 | 2 | 12 | ok | done |
| module_timeout | harness | timeout | None | 0 | 0 | 0 | ok | timeout |
| module_cancellation | harness | cancellation | None | 0 | 0 | 0 | ok | cancelled |
| expired_auth | auth_harness | expired_auth | None | 0 | 0 | 0 | ok | done |
