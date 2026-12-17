# Stage 1 Hypotheses: TRR8C35E7 — Clear ServiceNow Activity History & Audit Suppression

- **Local ID**: `TRR8C35E7`
- **External ID(s)**: `T1685` (Disable or Modify Tools), `T1685.002`
- **Product / Platform**: ServiceNow (`snow`)
- **Status**: `hypothesized`

## Scope & Boundaries

- **In scope**: Deleting synthetic activity/event records via REST Table API, server-side `GlideRecord.deleteRecord()`, scheduled scripts (`sysauto_script`), Auto-Flush retention rules (`sys_auto_flush`), table rotation controls (`sys_table_rotation`), Direct SOAP `deleteRecord`, disabling per-table auditing (`sys_dictionary.audit=false`), and expanding `glide.parameter.dump.table_denylist`.
- **Out of scope / Non-destructive boundary**: Destructive full-table deletion (`Delete All Records`), wiping historical audit/login logs, or raw SQL `DROP`/`TRUNCATE` commands against live platform tables are evaluated only via ACL/privilege boundary checks so all tests remain safe and reversible.

## MECE Candidate Procedures (`P1`–`P8`)

| Candidate | Proposed Mechanism | Reversible Test Target | Open `[?]` Question | Paired ART Test |
| --- | --- | --- | --- | --- |
| `P1` | REST Table API `DELETE` on log/history tables | Synthetic `sysevent` + non-existent ID `DELETE` probes on `syslog_transaction`, `sys_audit*`, `sys_script_execution_history`, `sys_user_login_history` | Which log tables block REST `DELETE` even for `admin` (`403` vs `404`/`204`)? | `T1685` Test #1 |
| `P2` | Server-side `GlideRecord.deleteRecord()` (`sys.scripts.do`, `setWorkflow(false)`) | Synthetic `sysevent` + synthetic `sys_audit` entry | Can server-side `GlideRecord` delete rows in `sysevent` / `sys_audit`? What does `ScriptBackgroundCheck` / `security_log_0.txt` record? | `T1685` Test #2 |
| `P3` | Scheduled Job (`sysauto_script`) staged log deletion | Inactive synthetic job (`ATOMIC_T1685_P3_TEMP_JOB`) created & deleted | Does `sysauto_script` creation emit `sys_audit` & `GLIDE_RECORD_ACCESS`? | `T1685` Test #3 |
| `P4` | Table Cleaner / Auto-Flush (`sys_auto_flush`) tampering | Harmless synthetic rule (`age_in_seconds=999999999`, `active=false`) created & deleted | Does `sys_auto_flush` trigger `sys_audit` / `sys_audit_delete` / `security_log_0.txt`? | `T1685` Test #4 |
| `P5` | Table Rotation (`sys_table_rotation`) boundary check | Read + fake-ID `DELETE` check as `admin` & `itil` | What ACL protects `sys_table_rotation` modification/deletion? | `T1685` Test #5 |
| `P6` | Direct SOAP `deleteRecord` (`sysevent.do?SOAP`) | Synthetic `sysevent` row | Distinct `soap` deletion telemetry? | `T1685` Test #6 |
| `P7` | Disable Table Auditing (`sys_dictionary.audit=false`) | Toggle `sys_report` collection dictionary `audit=false`, create/delete synthetic report, restore `audit=true` | Does toggling `audit=false` halt `sys_audit` for `sys_report`, and what logs catch the `sys_dictionary` change itself? | `T1685` Test #7 |
| `P8` | Expand `glide.parameter.dump.table_denylist` | Temporarily append `incident`, probe `incident`, restore exact original string | Does appending `incident` immediately blind `syslog_transaction.url`, and does `sys_audit` / `security_log_0.txt` record the `sys_properties` change? | `T1685` Test #8 |
