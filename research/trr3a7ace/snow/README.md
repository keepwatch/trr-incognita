# Account Manipulation: Additional Cloud Roles (ServiceNow)

## Metadata

| Key | Value |
| --- | --- |
| ID | TRR3A7ACE |
| External IDs | [T1098.003] |
| Tactics | Privilege Escalation, Persistence |
| Platforms | ServiceNow |
| Contributors | Research Contributor |

### Scope Statement

This report documents how adversaries grant, inherit, delegate, or stealthily
assign privileged roles inside a ServiceNow instance across the REST Table
API, group membership cascades, role-hierarchy poisoning, privilege delegation,
the REST Batch API, Direct SOAP web services, and server-side background
scripts (`setWorkflow(false)` and `autoSysFields(false)`). Initial credential or
session-cookie compromise and creating new accounts from scratch are out of
scope.

Empirical telemetry observations in this report were validated against a
ServiceNow Brazil release instance using isolated synthetic test users,
groups, and benign roles that were removed immediately after each test.

## Technique Overview

As [Trusted Service Infrastructure (TSI)][tsi-ref], ServiceNow governs platform
administration, script execution, credential access, and MID Server control
through database-backed roles rather than operating-system groups. Escalating
an account's roles—or silently poisoning role inheritance—grants persistent
control across workflows and connected infrastructure. As noted in [Writing
TRRs for TSI][tsi-method] and [MDSec's ServiceNow research][mdsec-snow],
adversaries can escalate directly or indirectly, including tampering with role
inheritance (`sys_user_role_contains`) or attempting stealth server-side script
modifications.

## Technical Background

### Role Assignment & Inheritance Model

ServiceNow evaluates privileges across four primary tables:

- **`sys_user_has_role`**: Direct and group-inherited user-to-role bindings.
- **`sys_user_grmember` & `sys_group_has_role`**: Adding a user to a group
  automatically inserts inherited rows into `sys_user_has_role`
  (`inherited=true`).
- **`sys_user_role_contains`**: Transitive role-inheritance edges linking a
  parent role to contained child roles (`role` contains `contains`).
- **`sys_user_delegate`**: Time-bounded delegation of assignments and
  approvals between accounts.

### Empirical Telemetry Findings on ServiceNow Brazil

Testing all seven execution paths on ServiceNow Brazil uncovered three critical
telemetry behaviors:

1. **`sys_audit_role` stayed empty across all tested assignments**: All seven
   procedures produced zero rows in `sys_audit_role`. Furthermore, `sys_audit`
   logged `fieldname=DELETED` when assignments were reverted, rather than
   logging the initial `INSERT`.
2. **Per-node `security_log_0.txt` (`SECLOG`) captured every `sys_user_has_role`
   grant**: Direct REST, Group cascade, Batch, Direct SOAP
   (`SOAPProcessorThread`), and stealth Background Script (`setWorkflow(false)`)
   inserts all emitted `event="GLIDE_RECORD_ACCESS"` (`db_operation="insert"`,
   `table="sys_user_has_role"`, `watched_field_values="role EQ ... user ..."`)
   in per-node `security_log_0.txt`.
3. **`setWorkflow(false)` and `autoSysFields(false)` do not defeat security
   logging**: Even with both flags set inside `/sys.scripts.do`, ServiceNow
   still recorded `syslog` (`ScriptBackgroundCheck`),
   `sys_script_execution_history`, `sys_audit` (`DELETED`), `sys_audit_delete`,
   and `security_log_0.txt` (`GLIDE_RECORD_ACCESS` and
   `BACKGROUND_SCRIPT_EXECUTION`).

None of `sys_user_has_role`, `sys_user_grmember`, `sys_user_role_contains`,
`sys_user_delegate`, `sys_user_group`, or `sys_user_role` appear in
`glide.parameter.dump.table_denylist`. Low-privilege (`itil`) REST writes to
`sys_user_has_role` returned `HTTP 403` and logged `syslog` (`level=2`,
`ServletErrorListener`) alongside `syslog_transaction`
(`http_response_code=200`, `output_length=0`).

## Procedures

| ID | Title | Tactic |
| --- | --- | --- |
| TRR3A7ACE.SNOW.A | Direct REST Table API Role Assignment | Privilege Escalation, Persistence |
| TRR3A7ACE.SNOW.B | Indirect Role Grant via Group Membership | Privilege Escalation, Persistence |
| TRR3A7ACE.SNOW.C | Role Hierarchy Inheritance Poisoning | Privilege Escalation, Persistence |
| TRR3A7ACE.SNOW.D | User Delegation Grant | Privilege Escalation, Persistence |
| TRR3A7ACE.SNOW.E | REST Batch API Opaque Role Assignment | Privilege Escalation, Persistence |
| TRR3A7ACE.SNOW.F | Direct SOAP Web Service Role Assignment | Privilege Escalation, Persistence |
| TRR3A7ACE.SNOW.G | Stealth Background Script Role Assignment | Privilege Escalation, Persistence |

### Procedure A: Direct REST Table API Role Assignment (TRR3A7ACE.SNOW.A)

An adversary with privileged REST access submits
`POST /api/now/table/sys_user_has_role` naming target `user` and `role`
`sys_id` values.

#### Detection Data Model

![TRR3A7ACE.SNOW.A Detection Data Model](ddms/trr3a7ace_snow_a.png)

In lab validation, `syslog_transaction` logged `type=rest` (`POST` status
`201`), `security_log_0.txt` recorded `GLIDE_RECORD_ACCESS` (`insert` on
`sys_user_has_role`), and deleting the assignment triggered `sys_audit`
(`DELETED`) and `sys_audit_delete`. Unprivileged `itil` attempts returned `403`,
logged `ServletErrorListener` (`level=2`) in `syslog`, and recorded
`output_length=0` in `syslog_transaction`.

### Procedure B: Indirect Role Grant via Group Membership (TRR3A7ACE.SNOW.B)

An adversary inserts a `sys_user_grmember` record via
`POST /api/now/table/sys_user_grmember` adding a controlled user to a
privileged `sys_user_group`, triggering ServiceNow's business-rule cascade into
`sys_user_has_role` (`inherited=true`).

#### Detection Data Model

![TRR3A7ACE.SNOW.B Detection Data Model](ddms/trr3a7ace_snow_b.png)

In addition to `syslog_transaction`, ServiceNow emitted `sysevent` records
(`sn_change_cab.group_member.added` and `.removed`) and a cascaded
`GLIDE_RECORD_ACCESS` (`insert` on `sys_user_has_role`) in `security_log_0.txt`.

### Procedure C: Role Hierarchy Inheritance Poisoning (TRR3A7ACE.SNOW.C)

An adversary inserts a transitive containment link via `POST
/api/now/table/sys_user_role_contains`, causing a lower-privilege custom role
to inherit privileged capabilities silently.

#### Detection Data Model

![TRR3A7ACE.SNOW.C Detection Data Model](ddms/trr3a7ace_snow_c.png)

Lab validation recorded `syslog_transaction` (`type=rest`, `201`), `sysevent`
(`text_index` on `sys_user_role_contains`), `sys_audit` (`DELETED` upon
removal), and zero rows in `sys_audit_role` or `sys_audit_delete`.

### Procedure D: User Delegation Grant (TRR3A7ACE.SNOW.D)

An adversary creates a record in `sys_user_delegate` (`POST
/api/now/table/sys_user_delegate`) delegating approvals or task assignments to a
controlled account.

#### Detection Data Model

![TRR3A7ACE.SNOW.D Detection Data Model](ddms/trr3a7ace_snow_d.png)

ServiceNow logged `syslog_transaction` (`type=rest`), `sysevent`
(`notification_provider.process` referencing `sys_user_delegate`), and
`sys_audit` (`DELETED` upon cleanup).

### Procedure E: REST Batch API Opaque Role Assignment (TRR3A7ACE.SNOW.E)

An adversary encapsulates `POST /api/now/table/sys_user_has_role` inside `POST
/api/now/v1/batch`, hiding `sys_user_has_role` from `syslog_transaction.url`.

#### Detection Data Model

![TRR3A7ACE.SNOW.E Detection Data Model](ddms/trr3a7ace_snow_e.png)

ServiceNow logged only `type=batch_rest` (`url=/api/now/v1/batch?`) in
`syslog_transaction`, but per-node `security_log_0.txt` still captured
`GLIDE_RECORD_ACCESS` (`insert` on `sys_user_has_role`).

### Procedure F: Direct SOAP Web Service Role Assignment (TRR3A7ACE.SNOW.F)

An adversary invokes `POST /sys_user_has_role.do?SOAP` (`insert` action) using a
session cookie or Basic Auth, bypassing `/api/now/*` REST Access Policies.

#### Detection Data Model

![TRR3A7ACE.SNOW.F Detection Data Model](ddms/trr3a7ace_snow_f.png)

ServiceNow logged `syslog_transaction` (`type=soap`,
`url=/sys_user_has_role.do?SOAP`) and `GLIDE_RECORD_ACCESS` (`insert` from
`SOAPProcessorThread`) in `security_log_0.txt`.

### Procedure G: Stealth Background Script Role Assignment (TRR3A7ACE.SNOW.G)

An `admin` submits a `/sys.scripts.do` Background Script calling
`gr.setWorkflow(false)` and `gr.autoSysFields(false)` while inserting into
`sys_user_has_role`.

#### Detection Data Model

![TRR3A7ACE.SNOW.G Detection Data Model](ddms/trr3a7ace_snow_g.png)

Despite both stealth flags, ServiceNow still recorded `syslog_transaction`
(`type=other`), verbatim source in `syslog` (`ScriptBackgroundCheck`) and
`sys_script_execution_history`, `sys_audit` (`DELETED`) and `sys_audit_delete`,
and both `GLIDE_RECORD_ACCESS` and `BACKGROUND_SCRIPT_EXECUTION` in
`security_log_0.txt`.

## Available Emulation Tests

All procedures are paired with reversible synthetic tests in
[`atomics/T1098.003/T1098.003.yaml`][art-t1098]:

| Procedure | Emulation Test(s) |
| --- | --- |
| `TRR3A7ACE.SNOW.A` | `TRR3A7ACE.SNOW.A — ServiceNow Direct Role Assignment via REST Table API` |
| `TRR3A7ACE.SNOW.B` | `TRR3A7ACE.SNOW.B — ServiceNow Indirect Role Grant via Group Membership` |
| `TRR3A7ACE.SNOW.C` | `TRR3A7ACE.SNOW.C — ServiceNow Role Hierarchy Inheritance Poisoning (sys_user_role_contains)` |
| `TRR3A7ACE.SNOW.D` | `TRR3A7ACE.SNOW.D — ServiceNow User Delegation Grant (sys_user_delegate)` |
| `TRR3A7ACE.SNOW.E` | `TRR3A7ACE.SNOW.E — ServiceNow Batch API Opaque Role Assignment` |
| `TRR3A7ACE.SNOW.F` | `TRR3A7ACE.SNOW.F — ServiceNow Direct SOAP Role Assignment` |
| `TRR3A7ACE.SNOW.G` | `TRR3A7ACE.SNOW.G — ServiceNow Stealth Background Script Role Assignment (setWorkflow false)` |

## References

- [MITRE ATT&CK T1098.003: Additional Cloud Roles][T1098.003]
- [Trusted Service Infrastructure (TSI) — Thriving Defense][tsi-ref]
- [Writing TRRs for TSI — Thriving Defense][tsi-method]
- [MDSec: Exploring ServiceNow for Red Team Operations][mdsec-snow]

[T1098.003]: https://attack.mitre.org/techniques/T1098/003/
[tsi-ref]: https://thrivingdefense.com/reference/Trusted-Service-Infrastructure-(TSI)
[tsi-method]: https://thrivingdefense.com/methodology/Writing-TRRs-for-TSI
[mdsec-snow]: https://www.mdsec.co.uk/2023/02/exploring-servicenow-for-red-team-operations/
[art-t1098]: ../../../atomics/T1098.003/T1098.003.yaml
