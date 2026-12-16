# Background Research: TRR3A7ACE — Account Manipulation: Additional Cloud Roles (ServiceNow)

- **Local ID**: `TRR3A7ACE`
- **External ID(s)**: `T1098.003` (Additional Cloud Roles), related `T1098`
- **Product / Platform**: ServiceNow (`snow`)
- **Primary Reference**: [Writing TRRs for TSI — Thriving Defense](https://thrivingdefense.com/methodology/Writing-TRRs-for-TSI); [MDSec: Exploring ServiceNow for Red Team Operations](https://www.mdsec.co.uk/2023/02/exploring-servicenow-for-red-team-operations/)

## Architectural Context

ServiceNow authorization relies on a relational RBAC model stored in standard database tables:

- **Direct user-role assignment (`sys_user_has_role`)**: Grants a named role (`admin`, `security_admin`, `itil`, `soap_query`) directly to a `sys_user`.
- **Group membership inheritance (`sys_user_grmember` + `sys_group_has_role`)**: Adding a user to a group (`sys_user_group`) automatically cascades inherited roles into `sys_user_has_role` (`inherited=true`).
- **Role hierarchy / inheritance (`sys_user_role_contains`)**: Adding a `contains` relationship causes any holder of a seemingly benign child/custom role to inherit privileged roles silently.
- **Delegation (`sys_user_delegate`)**: Grants time-bounded task/approval/assignment delegation between users.

Auditing changes to roles typically involves `sys_audit`, `sys_audit_role`, `sys_audit_delete`, `syslog_transaction`, `sysevent`, and per-node `security_log_0.txt` (`SECLOG`), whereas server-side `GlideRecord` mutations using `setWorkflow(false)` and `autoSysFields(false)` are theorized to suppress or alter parts of this audit chain `[?]`.
