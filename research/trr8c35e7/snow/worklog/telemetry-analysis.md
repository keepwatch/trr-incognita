# Stage 2 Telemetry Analysis & Procedure Consolidation: TRR8C35E7

- **Local ID**: `TRR8C35E7`
- **External ID(s)**: `T1685` (Disable or Modify Tools), `T1685.002` (Disable or Modify Cloud Log)
- **Target Environment**: ServiceNow Brazil release (all mutations performed strictly on temporary synthetic fixtures and reverted immediately; `sys_report.audit='true'` and `glide.parameter.dump.table_denylist` verified restored)
- **Execution Dates**: `2026-12-16` (`P1`, `P3`–`P8`) & `2026-12-17` (`P2` interactive `/sys.scripts.do`)
- **Raw Telemetry Location**: `telemetry/` (local, gitignored — all values sanitized)

## Candidate Execution Summary

| Candidate | Executed? | Outcome | Observed Telemetry Sources | Key Sanitized Indicators | Canonical Procedure |
| --- | --- | --- | --- | --- | --- |
| `P1` (REST `DELETE` Logs) | Yes | `sysevent` `DELETE=204`; fake-ID probes on `syslog_transaction`, `sys_audit`, `sys_audit_role`, `sys_audit_delete`, `sys_script_execution_history`, `sys_user_login_history` returned `HTTP 404` (`admin` clears delete ACL!) | `syslog_transaction`, `sys_audit` (`sysevent` `DELETED`) | Non-denylisted `sysevent`/`sys_script_execution_history`; `sys_audit` IS in `table_denylist` | `TRR8C35E7.SNOW.A` |
| `P2` (Background Script `GlideRecord.deleteRecord()`) | Yes | `sysevent_del=true`, `audit_ins=true`, `audit_del=true` (even with `setWorkflow(false)`) | `syslog_transaction` (`type=other`), `syslog` (`ScriptBackgroundCheck` + `*** Script`), `sys_script_execution_history`, `sys_audit` (`sysevent` + `sys_delete_recovery` `DELETED`; **0 rows for deleted `sys_audit` row**) | Deleting `sys_audit` via `GlideRecord` leaves zero `sys_audit`/`sys_audit_delete` traces for the deleted `sys_audit` row itself, while script execution still logs verbatim across 3 sources | `TRR8C35E7.SNOW.B` |
| `P3` (Scheduled Cleanup Job `sysauto_script`) | Yes | `POST 201`, deleted `204` | `syslog_transaction` (`type=rest`), `sys_audit` (`sysauto_script` `DELETED`), `sysevent` | `url=/api/now/table/sysauto_script?` (not denylisted) | `TRR8C35E7.SNOW.C` |
| `P4` (`sys_auto_flush`) & `P5` (`sys_table_rotation`) | Yes | `sys_auto_flush` `POST` **blocked `HTTP 403`** even for `admin` (`out=0`); `sys_table_rotation` readable by `itil` & `admin`, fake-ID `DELETE=404` | `syslog_transaction` (`out=0` on `403`, `http_response_code=200`) | REST ACL protects `sys_auto_flush` | `TRR8C35E7.SNOW.D` |
| `P6` (SOAP `sysevent.do?SOAP`) | Unverified (`401` cookie expired) | Legacy SOAP variant `[?]` | N/A | Noted as legacy unverified variant `[?]` under `TRR8C35E7.SNOW.A` | Variant note in `A` `[?]` |
| `P7` (`sys_dictionary.audit=false` — `T1685.002`) | Yes | `PATCH 200`, suppressed `sys_audit` field rows on subsequent `sys_report` insert; restored `audit=true` | `sys_audit` (`sys_dictionary.audit` `1->0` and `0->1`; `sys_report` `DELETED` only), `sys_audit_delete` (`sys_report`), `syslog` (`SysCacheRealFormFlush`) | Field-change audit halted immediately while `sys_dictionary.audit` `1->0` mutation itself wrote to `sys_audit` | `TRR8C35E7.SNOW.E` |
| `P8` (`glide.parameter.dump.table_denylist` tampering) | Yes | Appending `incident` (`PATCH 200`) immediately stripped query string from `syslog_transaction.url` (`url=/api/now/table/incident`); exact string restored | `sys_audit` (`sys_properties.value` old/new), `syslog_transaction`, `syslog` (`SysCacheRealFormFlush` `global_flush`) | `sys_properties` edits logged verbatim in `sys_audit` | `TRR8C35E7.SNOW.F` |

## Empirical Answers to `[?]` Questions

1. **REST `DELETE` boundaries (`P1`, `P4`, `P5`)**: `admin` passes REST `DELETE` ACLs on `sysevent` (`204`) and receives `404` (not `403`) on `syslog_transaction`, `sys_audit`, `sys_audit_role`, `sys_audit_delete`, `sys_script_execution_history`, `sys_user_login_history`, and `sys_table_rotation`, whereas `sys_auto_flush` is explicitly blocked (`HTTP 403`, `out=0`) over REST even for `admin`.
2. **Server-side `GlideRecord` `sys_audit` deletion (`P2`)**: `GlideRecord('sys_audit').deleteRecord()` with `setWorkflow(false)` succeeded (`audit_del=true`) and emitted **no** recursive `sys_audit` or `sys_audit_delete` entry for that deletion, whereas deleting `sysevent` still wrote `sys_audit` (`DELETED`). Meanwhile, `ScriptBackgroundCheck`, `syslog_transaction` (`type=other`), and `sys_script_execution_history` captured the deletion script verbatim.
3. **Table Audit Suppression (`P7`)**: Setting `sys_dictionary.audit=false` via REST suppressed field-change `sys_audit` entries on new `sys_report` creations immediately, but `sys_audit` still captured `sys_dictionary.audit` `1->0` and `sys_report` `DELETED`, and `sys_audit_delete` still captured deletions.
4. **`glide.parameter.dump.table_denylist` Suppression (`P8`)**: Appending `incident` via `PATCH /api/now/table/sys_properties/<id>` suppressed `incident` URL query strings immediately while writing full old/new strings in `sys_audit` (`tablename=sys_properties`, `fieldname=value`) and triggering `SysCacheRealFormFlush` (`global_flush`) in `syslog`.
