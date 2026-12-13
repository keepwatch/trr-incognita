# Platform Reference: ServiceNow (`snow`)

A living architectural and telemetry reference for researching Trusted Service Infrastructure (TSI) techniques on **ServiceNow**. Use this as a starting map—verify version-specific behavior and defaults against your target release and lab instance (PDI).

## Platform Metadata

- **Local platform code**: `snow` (`upstream_registered: false` in `platforms.json` until added to `tired-labs/techniques/platforms.json`)
- **Atomic Red Team `supported_platforms`**: `saas`

## Core Architecture & Execution Surfaces

ServiceNow is a multi-tenant-isolated (single-tenant instance) Java/Rhino-based SaaS platform built around a relational database (tables + `sys_id` primary keys), a unified HTTP/processor servlet layer, and server-side JavaScript (`GlideRecord`, `GlideRecordSecure`, `GlideSystem`, `GlideSysAttachment`):

| Surface | Endpoints / Tables | Typical Security Boundary |
| --- | --- | --- |
| **Table & Aggregate REST APIs** | `/api/now/table/{table}`, `/api/now/stats/{table}`, `/api/now/v1/batch`, `/api/now/v2/table/{table}` | Table/field ACLs + REST API Access Policies + `snc_platform_rest_api_access` / role checks |
| **Domain-Specific REST APIs** | `/api/sn_km_api/knowledge/articles`, `/api/now/attachment`, `/api/now/graphql`, custom Scripted REST APIs (`/api/{scope}/{api}`) | App-specific ACLs, Knowledge User Criteria, Attachment ACLs, GraphQL ACLs |
| **URL Processors & UI Views** | `/{table}_list.do?CSV\|JSONv2\|XML\|EXCEL\|PDF`, `/sys_attachment.do?sys_id=...`, `/kb_view.do`, `/xmlhttp.do` (GlideAjax) | Session auth / Basic auth, table ACLs, `glide.ui.permitted_tables`, export row limits |
| **Service Portal / Workspace** | `/api/now/sp/widget/{id}`, `/api/now/sp/page`, `sp_widget` (e.g. `widget-simple-list`), Next Experience GraphQL | Widget public flag, `GlideRecord` vs. `GlideRecordSecure` inside server scripts, ACLs |
| **Legacy Direct Web Services** | `/{table}.do?SOAP` / `?WSDL`, ODBC driver (translates SQL to web service calls) | `soap_query` / table ACLs, `glide.basicauth.required.soap` |
| **Reporting & Scheduled Exports** | `sys_report`, `sysauto_report`, `sys_export_set`, `sys_export_definition`, `sys_export_target` | `report_user` / `report_admin`, `export_set_admin`, MID Server / SFTP / Email targets |
| **Server-Side Scripting & Admin** | `sys.scripts.do` (Background Scripts), `sys_script_fix`, `sysauto_script`, Business Rules, Flow Designer, Update Sets (`sys_update_set`) | `admin` / `security_admin` / scoped admin roles (`catalog_admin`, `action_designer`, etc.); `GlideRecord` bypasses ACLs unlike `GlideRecordSecure` |

## Primary Native Telemetry Sources

| Table / Source | What It Records | Known Caveats & Blind Spots (Verified on Brazil) |
| --- | --- | --- |
| **`syslog_transaction`** | Inbound HTTP/UI/API transactions: `url`, `sys_created_by`, `remote_ip`, `type` (`rest`, `batch_rest`, `json`, `export`, `soap`, `form`, `other`), `output_length`, `response_time`, `session` | Short table-rotation retention; does **not** log JSON/XML POST bodies (masking GraphQL queries, Batch inner URLs, and SOAP filters). Strips query strings for tables in `glide.parameter.dump.table_denylist` (`kb_knowledge`, `sys_attachment_doc`, `sys_user`, `discovery_credentials`, `sn_hr_core_*`) while retaining them on non-denylisted tables (`incident`, Service Portal `/api/now/sp/*`, `kb_view.do`, `sys.scripts.do`). **Does NOT record `/sys_attachment.do` downloads.** |
| **`sysevent`** | Asynchronous platform event queue (`name`, `table`, `instance`, `parm1`, `parm2`, `user_name`, `user_id`) | `attachment.read` fires for legacy **`/sys_attachment.do`** downloads (`parm1`=filename, `parm2`=parent table), **but does NOT fire** for `/api/now/attachment/{id}/file` or raw `/api/now/table/sys_attachment_doc` reads (even with `glide.rest.debug=true`). |
| **`kb_use`** | Knowledge Management article view and usage logs (`article`, `user`, `viewed`, `used`) | Bypassed by direct Table API, Batch API, GraphQL, URL export processors, SOAP, and `GlideRecord` background scripts. |
| **`ts_query_kb` / `ts_query`** | Zing text search queries against Knowledge Bases / global search | Only fires on Zing text searches; direct encoded queries and REST/GraphQL/SOAP reads bypass it. |
| **`sys_audit` & `sys_audit_delete`** | Field-level inserts, updates, and deletes on audited tables (`tablename`, `documentkey`, `fieldname`, `oldvalue`, `newvalue`, `user`) | **Write-only**: stateless read/collection operations write zero `sys_audit` rows. Captures write-backed staging artifacts such as `sys_report` creation/deletion. |
| **`sys_export_set_log`** | Execution log of Export Sets (`export_set`, `message`, `level`, `sys_created_by`) | Covers only `sys_export_set` runs — not ad-hoc URL exports (`?JSONv2`/`?CSV`/`?XML`) or Table API dumps. |
| **`report_stats` & `report_stats_executions`** | Report execution counts and timing metrics | Performance-oriented metrics; creating a `sys_report` without UI execution writes zero rows here. |
| **`syslog` & `sys_script_execution_history`** | `syslog` (`source=ScriptBackgroundCheck`, opt-in `source=SOAPProcessor`) and `sys_script_execution_history` (`executed_by`, `script`, `result`, `transaction`) | Background Scripts (`/sys.scripts.do`) natively record the **verbatim executed script body** in `syslog`, `syslog_transaction.url`, and `sys_script_execution_history`. Opt-in `glide.processor.debug.SOAPProcessor=true` logs full incoming SOAP XML envelopes to `syslog`. By contrast, `glide.rest.debug=true` and `glide.graphql.debug=true` write only to per-node JVM logs (`localhost_log`), not database tables. |
| **Log Export Service (LES) / SIEM** | Streaming export of `syslog`, `syslog_transaction`, `sysevent`, and per-node `localhost_log` | Licensed add-on; required if organizations want node-level debug traces (`glide.rest.debug` / `glide.graphql.debug`) exported off-instance. |

## Privacy-Preserving Logging Recommendation (`glide.parameter.dump.table_denylist`)

ServiceNow's default `glide.parameter.dump.table_denylist` (~140 tables including `kb_knowledge`, `sys_attachment_doc`, `sys_user`, `discovery_credentials`, and `sn_hr_core_*` / `sn_hr_er_*`) redacts **all** inbound URL and form-POST parameters in `syslog_transaction.url` to prevent confidential form submissions (e.g., HR allegations, salaries, bank details, credentials) and sensitive search terms from leaking to platform admins or SIEM users.

From a security-monitoring standpoint, whole-table redaction can be **worse than the problem it solves**: it blinds defenders to structural forensic metadata (`sysparm_query` predicates, `sysparm_fields`, target attachment `sys_id`s on `sys_attachment_doc`, and `?CSV`/`?JSONv2` export flags) on the exact high-value tables adversaries target for collection.

**Recommended alternative (log-processing / ingestion layer)**:
- **Preserve structural & security-relevant metadata**: retain target table name, HTTP method, export format flags, pagination parameters (`sysparm_limit`, `sysparm_offset`), requested `sysparm_fields`, target record/attachment `sys_id`s, and query field names.
- **Selectively strip or hash sensitive values at the log-processing layer**: instead of suppressing entire tables in ServiceNow, apply field-level masking or keyed hashing (e.g., HMAC-SHA256) to PII, secrets, and HR/ER free-text parameter values in the telemetry pipeline (API gateway / TLS-inspecting proxy, Log Export Service stream processor, or SIEM ingestion pipeline such as Cribl/Vector/Logstash). Keyed hashing allows security analysts to correlate repeated accesses or enumeration against the same entity without exposing raw PII or secrets in log storage.

## Atomic Red Team Authoring Conventions for ServiceNow

1. **Platform tag**: Use `supported_platforms: [saas]`.
2. **Executors**: Prefer `bash` (`curl` + `jq`/Python) or `powershell` (`Invoke-RestMethod`) for HTTP/API tests, or `manual` only when a procedure strictly requires interactive browser UI state that cannot be reproduced via HTTP.
3. **Authentication & Parameters**:
   - Pass `instance_url` (default `https://dev00000.service-now.com`), `username` (default `atomic_test_user`), and `password` or `auth_header` via `input_arguments` (or read secrets from per-platform local env files such as `env/snow.env` — gitignored — so credentials do not sit in shell history).
   - Never hardcode real `.service-now.com` tenant hostnames, `sys_id`s from real organizations, or credentials.
4. **Repeatable Lab Bootstrap (Single Admin API Key)**:
   - ServiceNow prohibits attaching Token-Based Auth (`x-sn-apikey`) to the Global REST API Policy; each REST API needs a targeted policy.
   - To avoid manual UI setup across reruns, configure **one** admin account + **one** `x-sn-apikey` Inbound Authentication Profile + **one** REST API Access Policy on **Table API**, put `SNOW_INSTANCE_URL` and `SNOW_ADMIN_API_KEY` in `env/snow.env`, and run:
     ```bash
     python3 tools/snow_bootstrap.py --setup
     ```
     This provisions the remaining per-API `sys_api_access_policy` / `sys_auth_profile_mapping` records and least-privilege test-user roles via Table API, tracking every created `sys_id` in gitignored `env/snow_bootstrap_state.json` for clean rollback (`python3 tools/snow_bootstrap.py --teardown`).
4. **Safety & Cleanup**:
   - Read-only collection tests should target a small bounded slice (`sysparm_limit=5`) or a synthetic marker record (e.g. `ATOMIC_T1213_TEST`) rather than dumping entire tables.
   - Any test that creates a report, export set, scheduled job, or attachment must remove it in `cleanup_command`.
5. **Telemetry Capture**:
   - Record exact UTC start/end timestamps per test run so the operator can filter `syslog_transaction`, `sysevent`, `kb_use`, `sys_export_history`, and `syslog` cleanly when exporting into `telemetry/<candidate>/`.
