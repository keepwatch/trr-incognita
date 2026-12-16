# Stage 2 Telemetry Analysis & Procedure Consolidation: TRR3A7ACE

- **Local ID**: `TRR3A7ACE`
- **External ID(s)**: `T1098.003` (Account Manipulation: Additional Cloud Roles)
- **Target Environment**: ServiceNow Brazil release (default instance logging; synthetic user, benign roles, and group created and deleted around execution)
- **Execution Date**: `2026-12-16` (UTC)
- **Raw Telemetry Location**: `telemetry/` (local, gitignored — all values sanitized)

## Candidate Execution Summary

| Candidate | Executed? | Outcome | Observed Telemetry Sources | Key Sanitized Indicators | Canonical Procedure |
| --- | --- | --- | --- | --- | --- |
| `P1` (REST `sys_user_has_role`) | Yes | `itil=403`; `admin=201` (deleted `204`) | `syslog_transaction` (`3`), `syslog` (`1` on `403`), `sys_audit` (`DELETED`), `sys_audit_delete`, `security_log_0.txt` | `syslog`: `ServletErrorListener` `level=2` on `itil` `403` + `syslog_transaction` `out=0`; `security_log_0.txt`: `GLIDE_RECORD_ACCESS` `insert`/`delete` (`sys_user_has_role`); `sys_audit_role=0` | `TRR3A7ACE.SNOW.A` |
| `P2` (REST `sys_user_grmember`) | Yes | `create=201`, `inherited=1` row in `sys_user_has_role`, `del=204` | `syslog_transaction` (`3`), `sysevent` (`2`), `sys_audit` (`DELETED`), `sys_audit_delete`, `security_log_0.txt` | `sysevent`: `sn_change_cab.group_member.added` & `.removed`; `security_log_0.txt`: cascaded `GLIDE_RECORD_ACCESS` `insert` on `sys_user_has_role` | `TRR3A7ACE.SNOW.B` |
| `P3` (REST `sys_user_role_contains`) | Yes | `create=201`, `del=204` | `syslog_transaction` (`2`), `sys_audit` (`DELETED`), `sysevent` (`2`), `security_log_0.txt` | `sysevent`: `text_index` on `sys_user_role_contains`; `security_log_0.txt`: cascade cleanup queries on `sys_user_has_role`; `sys_audit_role=0` | `TRR3A7ACE.SNOW.C` |
| `P4` (REST `sys_user_delegate`) | Yes | `create=201`, `del=204` | `syslog_transaction` (`3`), `sysevent` (`2`), `syslog` (`3`), `sys_audit` (`DELETED`) | `sysevent`: `notification_provider.process` (`table=sys_user_delegate`) | `TRR3A7ACE.SNOW.D` |
| `P5` (Batch `sys_user_has_role`) | Yes | `batch=200 (sub=201)`, `del=204` | `syslog_transaction` (`type=batch_rest`), `sys_audit` (`DELETED`), `sys_audit_delete`, `security_log_0.txt` | `syslog_transaction` hides target table (`url=/api/now/v1/batch?`); `security_log_0.txt` still logs `GLIDE_RECORD_ACCESS` `insert` on `sys_user_has_role` | `TRR3A7ACE.SNOW.E` |
| `P6` (SOAP `sys_user_has_role.do?SOAP`) | Yes | `soap=200`, `created=True`, `del=204` | `syslog_transaction` (`type=soap`), `sys_audit` (`DELETED`), `sys_audit_delete`, `security_log_0.txt` | `url=/sys_user_has_role.do?SOAP`; `security_log_0.txt`: `GLIDE_RECORD_ACCESS` `insert` from `SOAPProcessorThread` | `TRR3A7ACE.SNOW.F` |
| `P7` (Stealth BG Script `setWorkflow(false)` + `autoSysFields(false)`) | Yes | `POST=200`, `stealth_ok=True` | `syslog_transaction` (`type=other`), `syslog` (`ScriptBackgroundCheck` + `*** Script`), `sys_script_execution_history`, `sys_audit` (`DELETED`), `sys_audit_delete`, `security_log_0.txt` | Even with `setWorkflow(false)` + `autoSysFields(false)`, ServiceNow STILL wrote `sys_audit` (`DELETED`), `sys_audit_delete`, `ScriptBackgroundCheck`, `sys_script_execution_history`, AND `security_log_0.txt` (`GLIDE_RECORD_ACCESS` + `BACKGROUND_SCRIPT_EXECUTION`) | `TRR3A7ACE.SNOW.G` |

## Empirical Answers to `[?]` Questions

1. **Q1 (Denylist & `itil` ACL)**: None of `sys_user_has_role`, `sys_user_grmember`, `sys_user_role_contains`, `sys_user_delegate`, `sys_user_group`, or `sys_user_role` are in `glide.parameter.dump.table_denylist` (only `sys_user` is). Low-privilege `itil` `POST` to `sys_user_has_role` returned `HTTP 403` and logged `syslog` (`ServletErrorListener`, `level=2`) + `syslog_transaction` (`http_response_code=200`, `output_length=0`).
2. **Q2 (`sys_audit_role` vs `sys_audit` / `sys_audit_delete`)**: **`sys_audit_role` remained empty (`0` rows) across ALL 7 procedures** on Brazil. `sys_audit` logged `DELETED` rows across `P1`–`P7` (not initial inserts), while `sys_audit_delete` logged deletions of `sys_user_has_role` (`P1`, `P5`, `P6`, `P7`) and `sys_user_grmember` (`P2`).
3. **Q3 (`setWorkflow(false)` + `autoSysFields(false)` in `P7`)**: Does **not** evade platform security telemetry — `sys_audit` (`DELETED`), `sys_audit_delete`, `syslog` (`ScriptBackgroundCheck`), `sys_script_execution_history`, and `security_log_0.txt` (`GLIDE_RECORD_ACCESS` + `BACKGROUND_SCRIPT_EXECUTION`) all recorded the operation.
4. **Q4 (`security_log_0.txt` `SECLOG`)**: Captured `event="GLIDE_RECORD_ACCESS"` (`db_operation="insert"`/`"delete"`, `table="sys_user_has_role"`, `watched_field_values="role EQ ... user EQ ..."`) for REST, Group cascade, Batch, SOAP, AND stealth Background Script grants, plus `BACKGROUND_SCRIPT_EXECUTION` for `P7`.
