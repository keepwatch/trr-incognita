# Disable or Modify Tools: Clear Activity History and Audit Suppression (ServiceNow)

## Metadata

| Key | Value |
| --- | --- |
| ID | TRR8C35E7 |
| External IDs | [T1685], [T1685.002] |
| Tactics | Defense Evasion |
| Platforms | ServiceNow |
| Contributors | Research Contributor |

### Scope Statement

This report documents how adversaries delete ServiceNow activity, event, and
audit history or suppress future audit and URL-parameter telemetry through the
REST Table API, server-side background scripts (`GlideRecord`), scheduled
cleanup scripts (`sysauto_script`), Table Cleaner and rotation controls,
per-table audit toggles (`sys_dictionary.audit`), and
`glide.parameter.dump.table_denylist` tampering. Initial privilege acquisition,
database-engine SQL truncation (`DROP`/`TRUNCATE`), and destructive full-table
wipes are out of scope; every lab test operated strictly on synthetic records
and reversible flags that were restored immediately after execution.

Empirical telemetry observations in this report were validated against a
ServiceNow Brazil release instance under default instance logging settings.

## Technique Overview

When operating inside [Trusted Service Infrastructure (TSI)][tsi-ref],
adversaries often attempt to remove traces of logins, script executions, role
changes, and API transactions—or blind future logging—to evade forensic review.
As outlined in [Writing TRRs for TSI][tsi-method], ServiceNow stores telemetry
across relational database tables (`syslog_transaction`, `sys_audit`,
`sys_audit_delete`, `sys_audit_role`, `sys_script_execution_history`,
`sysevent`, `sys_user_login_history`) governed by dictionary flags and
properties that privileged accounts can manipulate through multiple control
planes.

## Technical Background

### Telemetry Tables & Tampering Boundaries

Empirical probing on stock ServiceNow Brazil revealed clear differences across
deletion, retention, and logging-suppression interfaces:

- **REST `DELETE` boundaries**: Creating and deleting a synthetic `sysevent`
  row via REST Table API returned `HTTP 204` and wrote a `sys_audit`
  (`DELETED`) row. Probing non-existent IDs via `DELETE` as `admin` on
  `syslog_transaction`, `sys_audit`, `sys_audit_role`, `sys_audit_delete`,
  `sys_script_execution_history`, and `sys_user_login_history` returned
  `HTTP 404` rather than `HTTP 403`, showing `admin` clears the REST delete ACL
  on those log tables (`sys_audit` itself is in `table_denylist`, stripping
  deleted `sys_id`s from `syslog_transaction.url`).
- **Silent `sys_audit` deletion via `GlideRecord`**: Executing
  `gr.setWorkflow(false); gr.deleteRecord()` inside `/sys.scripts.do` deleted
  synthetic `sysevent` and `sys_audit` rows (`sysevent_del=true`,
  `audit_del=true`). Deleting the `sys_audit` row emitted **zero** recursive
  `sys_audit` or `sys_audit_delete` entries, whereas deleting `sysevent` wrote
  `sys_audit` (`DELETED`) for both `sysevent` and `sys_delete_recovery`.
  Nevertheless, running the deletion script through `/sys.scripts.do` still
  recorded the script verbatim across `syslog_transaction` (`type=other`),
  `syslog` (`ScriptBackgroundCheck`), and `sys_script_execution_history`.
- **Table Cleaner ACL enforcement**: Creating a synthetic retention rule in
  `sys_auto_flush` over REST was **blocked (`HTTP 403`, `output_length=0`)**
  even for `admin`, whereas `sys_table_rotation` allowed `itil` and `admin`
  reads and returned `404` to `admin` `DELETE` probes.
- **Partial field-audit suppression (`T1685.002`)**: Setting
  `sys_dictionary.audit=false` via REST (`HTTP 200`) immediately halted
  field-change `sys_audit` entries on new `sys_report` records while leaving
  `sys_audit` (`sys_dictionary.audit` `1->0`), `SysCacheRealFormFlush` in
  `syslog`, `DELETED` entries, and `sys_audit_delete` active.
- **URL parameter suppression (`table_denylist`)**: Appending a non-denylisted
  table (`incident`) to `glide.parameter.dump.table_denylist` via REST
  immediately stripped `sysparm_query` from `syslog_transaction.url`, while
  `sys_audit` (`sys_properties.value`) and `syslog` (`SysCacheRealFormFlush`)
  recorded the property change verbatim.

## Procedures

| ID | Title | Tactic |
| --- | --- | --- |
| TRR8C35E7.SNOW.A | REST Table API Activity Log Deletion | Defense Evasion |
| TRR8C35E7.SNOW.B | Server-Side Background Script Log and Audit Deletion | Defense Evasion |
| TRR8C35E7.SNOW.C | Scheduled Script Log-Cleanup Job Staging | Defense Evasion |
| TRR8C35E7.SNOW.D | Table Cleaner and Rotation Retention Tampering Boundary | Defense Evasion |
| TRR8C35E7.SNOW.E | Per-Table Field Audit Suppression (`sys_dictionary.audit`) | Defense Evasion |
| TRR8C35E7.SNOW.F | Transaction Parameter Logging Suppression (`table_denylist`) | Defense Evasion |

### Procedure A: REST Table API Activity Log Deletion (TRR8C35E7.SNOW.A)

An adversary with `admin` REST credentials issues `DELETE
/api/now/table/{log_table}/{sys_id}` against `sysevent`, `syslog_transaction`,
`sys_audit`, `sys_audit_role`, `sys_audit_delete`,
`sys_script_execution_history`, or `sys_user_login_history`. (Direct SOAP
`/{table}.do?SOAP` `deleteRecord` is an unverified legacy variant `[?]`.)

#### Detection Data Model

![TRR8C35E7.SNOW.A Detection Data Model](ddms/trr8c35e7_snow_a.png)

ServiceNow logged `syslog_transaction` (`type=rest`, `http_response_code=204`
on `sysevent` deletion and `404` on fake-ID ACL probes). Deleting `sysevent`
also emitted a `sys_audit` (`fieldname=DELETED`) row, while `sys_audit` URI
parameters are stripped by `glide.parameter.dump.table_denylist`.

### Procedure B: Server-Side Background Script Log and Audit Deletion (TRR8C35E7.SNOW.B)

An `admin` submits a server-side `GlideRecord` script via `POST /sys.scripts.do`
calling `deleteRecord()` or `deleteMultiple()` with `setWorkflow(false)` against
target `sysevent` or `sys_audit` records.

#### Detection Data Model

![TRR8C35E7.SNOW.B Detection Data Model](ddms/trr8c35e7_snow_b.png)

In lab validation (`sysevent_del=true`, `audit_ins=true`, `audit_del=true`),
deleting the `sys_audit` record left zero recursive `sys_audit` or
`sys_audit_delete` entries, whereas deleting `sysevent` left `sys_audit`
(`DELETED`) entries for `sysevent` and `sys_delete_recovery`. Critically,
`/sys.scripts.do` still logged the complete deletion script across
`syslog_transaction` (`type=other`), `syslog` (`ScriptBackgroundCheck`), and
`sys_script_execution_history`.

### Procedure C: Scheduled Script Log-Cleanup Job Staging (TRR8C35E7.SNOW.C)

An adversary creates a scheduled execution record (`POST
/api/now/table/sysauto_script`) containing recurring log-cleanup `GlideRecord`
logic to purge activity history asynchronously.

#### Detection Data Model

![TRR8C35E7.SNOW.C Detection Data Model](ddms/trr8c35e7_snow_c.png)

In lab validation using an inactive synthetic job (`ATOMIC_T1685_P3_TEMP_JOB`),
REST creation succeeded (`HTTP 201`), logging `syslog_transaction` (`type=rest`,
non-denylisted) and `sys_audit` (`DELETED` upon immediate cleanup).

### Procedure D: Table Cleaner and Rotation Retention Tampering Boundary (TRR8C35E7.SNOW.D)

An adversary attempts to shorten log retention or drop log rotations by
creating Table Cleaner rules in `sys_auto_flush` or modifying
`sys_table_rotation` via REST Table API.

#### Detection Data Model

![TRR8C35E7.SNOW.D Detection Data Model](ddms/trr8c35e7_snow_d.png)

Empirically on Brazil, REST `POST /api/now/table/sys_auto_flush` was rejected
with `HTTP 403` even for `admin` (logged in `syslog_transaction` with
`http_response_code=200` and `output_length=0`), while `sys_table_rotation`
allowed reads (`HTTP 200`) and fake-ID `DELETE` checks cleared the ACL (`404`).

### Procedure E: Per-Table Field Audit Suppression (`sys_dictionary.audit`) (TRR8C35E7.SNOW.E)

Mapping to `T1685.002`, an `admin` updates a table's collection record in
`sys_dictionary` (`PATCH /api/now/table/sys_dictionary/{sys_id}` setting
`audit="false"`) before creating or modifying records in that table, then
optionally restores `audit="true"`.

#### Detection Data Model

![TRR8C35E7.SNOW.E Detection Data Model](ddms/trr8c35e7_snow_e.png)

In lab validation on `sys_report`, setting `audit="false"` prevented
`sys_audit` field-change rows on a synthetic report insert, but left three
compensating signals: `sys_audit` logged `sys_dictionary.audit` (`1->0` and
`0->1`), `syslog` logged `SysCacheRealFormFlush`, and `sys_report` deletion
still wrote `sys_audit` (`DELETED`) and `sys_audit_delete`.

### Procedure F: Transaction Parameter Logging Suppression (`table_denylist`) (TRR8C35E7.SNOW.F)

An `admin` appends operational or target tables to `sys_properties` record
`glide.parameter.dump.table_denylist` via REST (`PATCH
/api/now/table/sys_properties/{sys_id}`) so ServiceNow strips query strings and
search predicates from subsequent `syslog_transaction.url` entries.

#### Detection Data Model

![TRR8C35E7.SNOW.F Detection Data Model](ddms/trr8c35e7_snow_f.png)

Appending `incident` immediately caused subsequent `incident` REST queries to
strip `sysparm_query` from `syslog_transaction.url`, while `sys_audit`
(`tablename=sys_properties`, `fieldname=value`) captured exact `oldvalue` and
`newvalue` strings and `syslog` logged `SysCacheRealFormFlush` (`global_flush`).

## Available Emulation Tests

All reversible validation tests are packaged in
[`atomics/T1685/T1685.yaml`][art-t1685]:

| Procedure | Emulation Test(s) |
| --- | --- |
| `TRR8C35E7.SNOW.A` | `TRR8C35E7.SNOW.A — ServiceNow REST Table API Activity Log Deletion` |
| `TRR8C35E7.SNOW.B` | `TRR8C35E7.SNOW.B — ServiceNow Server-Side GlideRecord Log and Audit Deletion` |
| `TRR8C35E7.SNOW.C` | `TRR8C35E7.SNOW.C — ServiceNow Scheduled Script Log-Cleanup Job Staging` |
| `TRR8C35E7.SNOW.D` | `TRR8C35E7.SNOW.D — ServiceNow Auto-Flush (sys_auto_flush) and Table Rotation Boundary Check` |
| `TRR8C35E7.SNOW.E` | `TRR8C35E7.SNOW.E — ServiceNow Table Audit Suppression (sys_dictionary.audit)` |
| `TRR8C35E7.SNOW.F` | `TRR8C35E7.SNOW.F — ServiceNow Transaction Parameter Redaction Suppression (table_denylist)` |

## References

- [MITRE ATT&CK T1685: Disable or Modify Tools][T1685]
- [MITRE ATT&CK T1685.002: Disable or Modify Cloud Log][T1685.002]
- [Trusted Service Infrastructure (TSI) — Thriving Defense][tsi-ref]
- [Writing TRRs for TSI — Thriving Defense][tsi-method]

[T1685]: https://attack.mitre.org/techniques/T1685/
[T1685.002]: https://attack.mitre.org/techniques/T1685/002/
[tsi-ref]: https://thrivingdefense.com/reference/Trusted-Service-Infrastructure-(TSI)
[tsi-method]: https://thrivingdefense.com/methodology/Writing-TRRs-for-TSI
[art-t1685]: ../../../atomics/T1685/T1685.yaml
