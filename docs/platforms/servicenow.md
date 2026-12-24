# Platform Reference: ServiceNow (`snow`)

A living architectural and telemetry reference for researching Trusted Service Infrastructure (TSI) techniques on **ServiceNow**. Use this as a starting map—verify version-specific behavior and defaults against your target release and lab instance (PDI).

## Platform Metadata

- **Local platform code**: `snow` (`upstream_registered: false` in `platforms.json` until added to `tired-labs/techniques/platforms.json`)
- **Atomic Red Team `supported_platforms`**: `saas`

## Core Architecture & Execution Surfaces

ServiceNow is a multi-tenant-isolated (single-tenant instance) Java/Rhino-based SaaS platform built around a relational database of named tables (such as `kb_knowledge`, `incident`, and `sys_user`), where each individual **record (row)** is uniquely identified by a 32-character hexadecimal `sys_id` primary key (GUID). It exposes a unified HTTP/processor servlet layer and server-side JavaScript runtime (`GlideRecord`, `GlideRecordSecure`, `GlideSystem`, `GlideSysAttachment`).

- **`GlideRecord` vs. `GlideRecordSecure`**: `GlideRecord` is ServiceNow's core server-side JavaScript ORM class used in Business Rules, Script Includes, Scheduled Jobs, Fix Scripts, Service Portal widgets, and Background Scripts to query and modify database records. Developers intentionally use `GlideRecord` for backend automation and workflows that must read or update records/fields outside the triggering user's ACLs (and because it is the historical default API); however, it **bypasses table and field ACL evaluation**. `GlideRecordSecure` is the ACL-enforcing subclass and should be used in user-facing server scripts (such as Service Portal widgets or custom Scripted REST APIs) that act on behalf of a caller.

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
| **`syslog_transaction`** | Inbound HTTP/UI/API transactions: `url`, `sys_created_by`, `remote_ip`, `type` (`rest`, `batch_rest`, `json`, `export`, `soap`, `form`, `other`), `http_response_code`, `output_length`, `response_time`, `session` | Short table-rotation retention; does **not** log JSON/XML POST bodies (masking GraphQL queries, Batch inner URLs, and SOAP filters). Strips query strings for tables in `glide.parameter.dump.table_denylist` (155 tables by default on Brazil, **inherited down table hierarchies** such as `discovery_credentials` -> `api_key_credentials`) while retaining them on non-denylisted tables (`incident`, `sys_script_include`, `sys_properties`, `ecc_queue`, `oauth_entity`, `sys_auth_profile_basic`, Service Portal `/api/now/sp/*`, `sys.scripts.do`). **Empirically records `http_response_code=200` even on Table API `HTTP 403` ACL denials (`output_length=0` is the only DB failure signal). Does NOT record `/sys_attachment.do` downloads.** |
| **`sysevent`** | Asynchronous platform event queue (`name`, `table`, `instance`, `parm1`, `parm2`, `user_name`, `user_id`) | `attachment.read` fires for legacy **`/sys_attachment.do`** downloads (`parm1`=filename, `parm2`=parent table), **but does NOT fire** for `/api/now/attachment/{id}/file` or raw `/api/now/table/sys_attachment_doc` reads (even with `glide.rest.debug=true`). |
| **`kb_use`** | Knowledge Management article view and usage logs (`article`, `user`, `viewed`, `used`) | Bypassed by direct Table API, Batch API, GraphQL, URL export processors, SOAP, and `GlideRecord` background scripts. |
| **`ts_query_kb` / `ts_query`** | Zing text search queries against Knowledge Bases / global search | `ts_query` fires on `/api/now/globalsearch/search` (`search_term`, `user`), **but is bypassed** by Table API `123TEXTQUERY321`, Table API `LIKE`, Batch API, GraphQL, and Background Scripts. |
| **`sys_audit` & `sys_audit_delete`** | Field-level inserts, updates, and deletes on audited tables (`tablename`, `documentkey`, `fieldname`, `oldvalue`, `newvalue`, `user`) | **Write-only**: stateless read/collection operations write zero `sys_audit` rows. Captures write-backed staging artifacts such as `sys_report` creation/deletion. |
| **`sys_export_set_log`** | Execution log of Export Sets (`export_set`, `message`, `level`, `sys_created_by`) | Covers only `sys_export_set` runs — not ad-hoc URL exports (`?JSONv2`/`?CSV`/`?XML`) or Table API dumps. |
| **`report_stats` & `report_stats_executions`** | Report execution counts and timing metrics | Performance-oriented metrics; creating a `sys_report` without UI execution writes zero rows here. |
| **`syslog` & `sys_script_execution_history`** | `syslog` (`source=ScriptBackgroundCheck`, opt-in `source=SOAPProcessor`, `ServletErrorListener`) and `sys_script_execution_history` (`executed_by`, `script`, `result`, `transaction`) | Background Scripts (`/sys.scripts.do`) natively record the **verbatim executed script body** in `syslog`, `syslog_transaction.url`, and `sys_script_execution_history` (plain `admin` is sufficient on Brazil; `security_admin` is not required). By contrast, Fix Scripts (`sys_script_fix`) bypass `sys_script_execution_history` and log to **`sys_progress_worker`**, and **`/xmlhttp.do`** (Fix Script `ScriptFixXMLHttpProcessor` and GlideAjax) writes **zero `syslog_transaction` rows**. Opt-in `glide.processor.debug.SOAPProcessor=true` logs full incoming SOAP XML envelopes to `syslog` (`source=SOAPProcessor`, `sys_created_by=<user>`). `glide.rest.debug=true`, `glide.graphql.debug=true`, and `glide.sp.debug=true` write only to per-node JVM logs (`localhost_log`). |
| **`sys_update_xml` & `sys_update_version`** | Update Set customer updates and version snapshots for `sys_metadata`-descended script definitions (`name`, `type`, `action`, XML `payload`) | Primary authoring trail for `sys_script_fix`, `sys_script`, `sys_script_include`, `sys_ws_definition`/`sys_ws_operation`, `sys_ui_action`, `sp_widget`, `sys_hub_action_type_definition`, `sysevent_script_action`, `sys_transform_map`, `user_criteria`, `sc_cat_item_producer`, and `sys_filter_option_dynamic` — **verbatim script source is preserved inside `payload` even after record deletion** (initial `POST` inserts write zero `sys_audit` rows). **Bypassed** by `sysauto_script`, `sys_trigger` (Run Once self-deletes), and `/sys.scripts.do`. |
| **`sys_progress_worker`, `sys_flow_context`, `sys_import_set_run` & `sys_gs_incompatible_scripts`** | Subsystem-specific script execution & sandbox tables | `sys_progress_worker` tracks Fix Script runs (`Fix Script: <name>`); `sys_flow_context` tracks Workflow Studio Action runs (`sys_flow_log` is empty under default `com.glide.hub.flow_engine.log_level=WARN`); `sys_import_set` / `sys_import_set_run` track Transform Map runs; **`sys_gs_incompatible_scripts`** captures `KittyScriptEvaluator` (`rhino.sandbox`) syntax rejections (while valid sandboxed expressions silence `gs.info()` via `glide.security.sandbox_no_logging=true`). |
| **Node Logs (`v_logfiles`) / Log Export Service (LES)** | Per-node JVM files (`localhost_log.YYYY-MM-DD.txt`, `security_log_0.txt` `SECLOG`) streamed off-instance via LES | **Zero GraphQL query log tables exist in `sys_db_object`.** `glide.rest.debug=true` and `glide.graphql.debug=true` write solely to `localhost_log` (~165 MB/day uncompressed, ~97 MB `.gz` even on an idle PDI). Empirically, `glide.graphql.debug=true` logs `graphql_fields="GlideRecord_Query/<table>"` and selected fields in `localhost_log` **but still replaces `queryConditions` with `<scrubbed>`**. `security_log_0.txt` (gzipped via `/download_file.do`) logs logins, password resets, `BACKGROUND_SCRIPT_EXECUTION`, `PPROCESS_ACCESS_DENIED`, and **`GLIDE_RECORD_ACCESS`** on `sys_ws_definition` and `sysevent_script_action` inserts (and `oauth_entity` cascades on `sys_script_include` deletes), **but omits Table API `HTTP 403` ACL denials, GraphQL queries, and most other script-table inserts**. SIEM ingestion requires LES. |

## Platform-Wide `glide.parameter.dump.table_denylist` Anatomy & Privacy-Preserving Logging

On stock ServiceNow Brazil, `glide.parameter.dump.table_denylist` contains **155 comma-separated tables** and **inherits down table hierarchies** (e.g., `api_key_credentials` inherits redaction from `discovery_credentials`):

- **~103 HR, Employee Relations, Content Delivery & Campaign tables** (`sn_hr_core_*`, `sn_hr_er_*`, `sn_hr_ef_*`, `sn_hr_le_*`, `sn_hr_integrations_*`, `sn_cd_*`, `sn_ca_*`, `sn_br_*`, `sn_employee_profile`, `sn_esign_*`) — keep denylisted.
- **~41 Chat, Virtual Agent, Assessment, Draft & Utility tables** (`asmt_*`, `chat_queue_entry`, `live_group_profile`, `live_message`, `sys_cs_conversation`, `sys_cs_message`, `sn_shn_notes`, `draft_document`, `pdf_draft`, `signature_image`, `universal_request`, etc.) — keep denylisted.
- **11 high-value security & repository tables** (`sys_attachment`, `sys_attachment_doc`, `sys_attachment_doc_v2`, `kb_knowledge`, `kb_knowledge_base`, `discovery_credentials`, `sys_connection`, `sys_journal_field`, `sys_email`, `sys_user`, `sys_audit`) — whole-table redaction here blinds defenders to structural forensic metadata (`sysparm_query` predicates, `sysparm_fields`, `sysparm_limit`, target attachment `sys_id`s, and `?CSV`/`?JSONv2` export flags) on the exact tables adversaries prioritize across `T1213` and `T1552`.

For the exact table-by-table removal list, field/value-pattern scrubbing and HMAC-SHA256 keyed-hashing specification, and pipeline transformation example, see the platform-wide operational guide in [`controls/servicenow/DEFENSIVE_RECOMMENDATIONS.md`](../../controls/servicenow/DEFENSIVE_RECOMMENDATIONS.md#2-closing-glideparameterdumptable_denylist-blind-spots-safely) and [`controls/servicenow/INGESTION.md`](../../controls/servicenow/INGESTION.md).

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
