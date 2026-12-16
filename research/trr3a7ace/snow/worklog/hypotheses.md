# Stage 1 Hypotheses: TRR3A7ACE — Additional Cloud Roles (ServiceNow)

- **Local ID**: `TRR3A7ACE`
- **External ID(s)**: `T1098.003` (Additional Cloud Roles)
- **Product / Platform**: ServiceNow (`snow`)
- **Status**: `hypothesized`

## Scope & Boundaries

- **In scope**: Granting, inheriting, delegating, or stealthily manipulating ServiceNow roles using REST Table API, Batch API, Direct SOAP web services, and server-side Background Scripts (`sys.scripts.do`, including `setWorkflow(false)` / `autoSysFields(false)`).
- **Out of scope**: Initial authentication compromise, creating brand-new user accounts (`T1136.003`), or modifying conditional access policies (`T1556.009`).

## MECE Candidate Procedures (`P1`–`P7`)

| Candidate | Proposed Execution Surface / Mechanism | Overlap / Merge Suspect | Paired ART Test |
| --- | --- | --- | --- |
| `P1` | Direct role grant via REST Table API (`POST /api/now/table/sys_user_has_role`) | Baseline REST ACL + `sys_audit_role` behavior | `T1098.003` Test #1 |
| `P2` | Group-based indirect role grant (`POST /api/now/table/sys_user_grmember`) | Check whether group add cascades into `sys_user_has_role` + `sys_audit_role` `[?]` | `T1098.003` Test #2 |
| `P3` | Role-inheritance chain poisoning (`POST /api/now/table/sys_user_role_contains`) | Indirect RBAC graph mutation; check `sys_audit` vs `sys_audit_role` `[?]` | `T1098.003` Test #3 |
| `P4` | Privilege delegation (`POST /api/now/table/sys_user_delegate`) | Distinct delegation table vs role tables `[?]` | `T1098.003` Test #4 |
| `P5` | Opaque Batch API role grant (`POST /api/now/v1/batch`) | Conceals target table in `syslog_transaction.url`, verify `sys_audit_role` `[?]` | `T1098.003` Test #5 |
| `P6` | Direct SOAP role assignment (`POST /sys_user_has_role.do?SOAP` `insert`) | Distinct `soap` servlet path | `T1098.003` Test #6 |
| `P7` | Stealth Background Script role grant (`POST /sys.scripts.do` with `setWorkflow(false)` + `autoSysFields(false)`) | Verify whether `setWorkflow(false)` suppresses `sys_audit` / `sys_audit_role` `[?]` | `T1098.003` Test #7 |

## Open Verification Questions (`[?]`)

1. `[?]` **`itil` vs. `admin` ACLs & `table_denylist`**: Are `sys_user_has_role`, `sys_user_grmember`, `sys_user_role_contains`, and `sys_user_delegate` denied (`403`) to `itil`, and are any on `glide.parameter.dump.table_denylist`?
2. `[?]` **`sys_audit_role` vs. `sys_audit` coverage**: Which operations (`P1` direct, `P2` group, `P3` role_contains, `P4` delegate, `P5` Batch, `P6` SOAP) write to `sys_audit_role` vs `sys_audit` vs `sys_audit_delete`?
3. `[?]` **`setWorkflow(false)` + `autoSysFields(false)` (`P7`)**: Does server-side `setWorkflow(false)` suppress `sys_audit` or `sys_audit_role`, while still leaving `syslog` (`ScriptBackgroundCheck`) and `sys_script_execution_history`?
4. `[?]` **`security_log_0.txt` (`SECLOG`)**: Does `security_log_0.txt` record `BACKGROUND_SCRIPT_EXECUTION` or `GLIDE_RECORD_ACCESS` on role/privilege changes?
