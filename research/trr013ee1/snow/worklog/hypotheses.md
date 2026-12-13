# Stage 1 Hypotheses: TRR013EE1 — Data from Information Repositories (ServiceNow)

- **Local ID**: `TRR013EE1`
- **External ID**: `T1213`
- **Product / Platform**: ServiceNow (`snow`)
- **Status**: `hypothesized`

## Scope & Boundaries

- **In scope**: Reading, querying, downloading, or bulk-exporting repository records (e.g., `kb_knowledge`, `incident`, `cmdb_ci`, `sys_user`) and file attachments (`sys_attachment` / `sys_attachment_doc`) through ServiceNow's native APIs, UI processors, Service Portal widgets, reporting/export frameworks, or server-side script interfaces.
- **Out of scope**:
  - Initial access, credential theft, or session cookie hijacking (`T1078`, `T1539`).
  - Privilege escalation chains inside ServiceNow (prerequisites for higher-privilege candidates like `P10`/`P11`).
  - Host-side extraction from a MID Server OS or database backup outside ServiceNow's application layer.
  - Downstream network exfiltration channels outside the ServiceNow instance (`T1041`, `T1567`).

---

## MECE Candidate Procedures (`P1`–`P11`)

Each candidate targets a distinct ServiceNow architectural interface, servlet/processor, or privilege/ACL boundary. Temporary IDs (`P1`–`P11`) will be consolidated into canonical procedures (`TRR013EE1.SNOW.A`, `B`, ...) in Stage 2 after empirical telemetry analysis.

| Candidate | Proposed Name | Execution Surface / Endpoint | Typical Privileges | Overlap / Merge Suspect | Paired ART Test |
| --- | --- | --- | --- | --- | --- |
| `P1` | REST Table API Collection | `GET /api/now/table/{table}` | Valid user + table Read ACL (`snc_platform_rest_api_access` if enforced) | Suspect overlap with `P2`, `P8` | `T1213` Test #1 |
| `P2` | REST Batch API Encapsulated Collection | `POST /api/now/v1/batch` wrapping Table API `GET`s | Same as `P1` | Suspect merge with `P1` unless POST body hides target table in `syslog_transaction` | `T1213` Test #2 |
| `P3` | Knowledge Management REST API Collection | `GET /api/sn_km_api/knowledge/articles` | Valid user (or public KB) + Knowledge User Criteria | Suspect overlap with `P1` or UI `kb_view.do` depending on `kb_use` logging | `T1213` Test #3 |
| `P4` | GraphQL API Query Collection | `POST /api/now/graphql` | Valid user + GraphQL ACLs | Distinct POST-body query surface; check `syslog_transaction` payload opacity | `T1213` Test #4 |
| `P5` | Direct URL Export Processor (`?JSONv2` / `?CSV` / `?XML`) | `GET /{table}_list.do?JSONv2` (or `?CSV`, `?XML`, `?EXCEL`) | Valid user + table Read ACL (`glide.ui.permitted_tables` for system tables) | Distinct from REST `/api/now/*`; verify if `?CSV` and `?JSONv2` share identical logs | `T1213` Test #5 |
| `P6` | Service Portal Widget / GlideAjax Data Oracle | `POST/GET /api/now/sp/widget/{id}` (`widget-simple-list`) or `xmlhttp.do` | Public (if misconfigured) or low-priv portal user | Distinct server-script intermediary; may bypass ACLs if widget uses `GlideRecord` | `T1213` Test #6 |
| `P7` | Attachment Download (Attachment API & `sys_attachment.do`) | `GET /api/now/attachment/{id}/file` and `GET /sys_attachment.do?sys_id={id}` | Valid user + attachment & parent record Read ACL | Compare API vs. UI processor to verify if both emit `sysevent: attachment.read` | `T1213` Test #7 & #8 |
| `P8` | Raw Attachment Chunk Read (`sys_attachment_doc`) | `GET /api/now/table/sys_attachment_doc` | Valid user + `sys_attachment_doc` Read ACL (often `admin` or misconfigured) | Suspect merge with `P1` **unless** bypassing `attachment.read` makes it a distinct attachment path | `T1213` Test #9 |
| `P9` | Legacy Direct SOAP Web Service Collection | `POST /{table}.do?SOAP` (`getRecords`) | Valid user + `soap_query` / table Read ACL | Separate servlet & auth path (also used by ServiceNow ODBC driver) | `T1213` Test #10 |
| `P10` | Report & Export Set Bulk Extraction | `sys_report` / `sys_export_set` + `sys_export_definition` | `report_user`/`report_admin` or `export_set_admin` / `admin` | Distinct write-backed asynchronous export path (`sys_audit` + `sys_export_history`) | `T1213` Test #11 |
| `P11` | Server-Side Scripted Table Extraction (`GlideRecord`) | `sys.scripts.do` (Background Script) / `sys_script_fix` / `sysauto_script` | `admin` / `security_admin` / delegated script role | Distinct internal execution bypassing ACLs and HTTP table-endpoint logs | `T1213` Test #12 |

---

## Detailed Candidate Breakdown & Theorized Telemetry

### `P1`: REST Table API Collection
- **Mechanics**: Adversary sends paginated `GET /api/now/table/{table}` requests (e.g., `kb_knowledge`, `incident`, `cmdb_ci`) using Basic Auth, OAuth Bearer token, or a hijacked session cookie, tuning `sysparm_query`, `sysparm_fields`, `sysparm_limit`, and `sysparm_offset`.
- **Theorized Telemetry**:
  - `syslog_transaction`: `url` contains `/api/now/table/{table}` with query string parameters, `type` = REST/API `[?]`, `sys_created_by` / `user`, `remote_ip`, `response_status` = `200`.
  - Expected blind spots: Does **not** trigger `sys_audit` or `kb_use` `[?]`; response record count and contents are not logged.
- **Merge Criterion**: Baseline REST table-read telemetry signature against which `P2`, `P3`, and `P8` will be compared.

### `P2`: REST Batch API Encapsulated Collection
- **Mechanics**: Adversary sends `POST /api/now/v1/batch` with a JSON array `rest_requests` containing multiple internal `GET /api/now/table/...` or `/api/now/attachment/...` requests.
- **Theorized Telemetry**:
  - `syslog_transaction`: `url` logs `/api/now/v1/batch` `[?]`. Key question: does ServiceNow also emit child `syslog_transaction` entries for each batched sub-request, or is only the outer `/api/now/v1/batch` logged (hiding target tables)? `[?]`
- **Merge Criterion**: If child `syslog_transaction` rows are logged identically to `P1`, merge into `P1`. If only `/api/now/v1/batch` is logged without target table names, keep distinct.

### `P3`: Knowledge Management REST API Collection
- **Mechanics**: Adversary enumerates and retrieves KB articles via `GET /api/sn_km_api/knowledge/articles` (and `/api/sn_km_api/knowledge/articles/{sys_id}`), potentially passing search queries or filters.
- **Theorized Telemetry**:
  - `syslog_transaction`: `url` contains `/api/sn_km_api/knowledge/articles`.
  - `kb_use` / `ts_query_kb`: Verify empirically whether `sn_km_api` inserts view/search records here or bypasses them like `P1` `[?]`.
- **Merge Criterion**: Distinct if it enforces Knowledge User Criteria / writes `kb_use` or `ts_query_kb` differently from `P1`.

### `P4`: GraphQL API Query Collection
- **Mechanics**: Adversary sends `POST /api/now/graphql` containing GraphQL queries targeting available platform or Next Experience schemas (e.g., `GlideRecord_Query` resolvers where enabled).
- **Theorized Telemetry**:
  - `syslog_transaction`: `url` logs `/api/now/graphql`; POST body (queried tables and fields) is not logged in `syslog_transaction` `[?]`.
- **Merge Criterion**: Distinct from `P1` due to GraphQL schema/resolver execution path and opaque POST body telemetry.

### `P5`: Direct URL Export Processor (`?JSONv2` / `?CSV` / `?XML`)
- **Mechanics**: Adversary requests `GET /{table}_list.do?JSONv2` (or `?CSV`, `?XML`, `?EXCEL`, `?PDF`) with `sysparm_query` to stream table exports directly from the Core UI list processor.
- **Theorized Telemetry**:
  - `syslog_transaction`: `url` contains `/{table}_list.do` and the format processor query parameter (`JSONv2` / `CSV`) `[?]`.
  - Expected blind spots: Bypasses `/api/now/*` REST API Access Policies; does not write to `sys_export_history` `[?]`.
- **Merge Criterion**: Distinct from `P1` if handled by the UI servlet processor with different `type`/URL pattern and policy boundary. Verify whether `?JSONv2` and `?CSV` generate identical log shapes (if so, single procedure).

### `P6`: Service Portal Widget / GlideAjax Data Oracle
- **Mechanics**: Adversary invokes a Service Portal widget endpoint (`POST /api/now/sp/widget/widget-simple-list` or `GET /api/now/sp/widget/{id}?t={table}`) or a client-callable GlideAjax Script Include via `/xmlhttp.do` to coerce server-side widget/script logic into returning table rows.
- **Theorized Telemetry**:
  - `syslog_transaction`: `url` logs `/api/now/sp/widget/...` or `/xmlhttp.do`. When table selection is passed in POST JSON (or hardcoded in a GlideAjax Script Include), the queried table name may not appear in `url` `[?]`.
- **Merge Criterion**: Distinct because an intermediary server-side script mediates the read (and may bypass table ACLs when using `GlideRecord` or unauthenticated `public=true` widgets).

### `P7`: Attachment Download (Attachment API & `sys_attachment.do`)
- **Mechanics**: Adversary enumerates `sys_attachment` metadata (or learns a `sys_id`) and downloads binary files via either the REST Attachment API (`GET /api/now/attachment/{sys_id}/file`) or the legacy UI processor (`GET /sys_attachment.do?sys_id={sys_id}`).
- **Theorized Telemetry**:
  - `syslog_transaction`: `url` logs `/api/now/attachment/{sys_id}/file` or `/sys_attachment.do?sys_id={sys_id}`.
  - `sysevent`: Theorized to emit `name=attachment.read` with `instance={sys_id}` and `parm2={parent_table}` `[?]`.
- **Merge Criterion**: Compare ART Test #7 (Attachment API) and Test #8 (`sys_attachment.do`). If both emit `attachment.read` through the same attachment streaming subsystem, consolidate or note endpoint variants clearly; if one omits `attachment.read`, keep split.

### `P8`: Raw Attachment Chunk Read (`sys_attachment_doc`)
- **Mechanics**: Instead of downloading via the Attachment API or `sys_attachment.do`, the adversary queries `GET /api/now/table/sys_attachment_doc?sysparm_query=sys_attachment={sys_id}` via Table API and locally reassembles/decodes the Base64 4 KB `data` chunks.
- **Theorized Telemetry**:
  - `syslog_transaction`: `url` shows `/api/now/table/sys_attachment_doc`.
  - `sysevent`: Theorized to **bypass** `attachment.read` completely `[?]`.
- **Merge Criterion**: If it behaves identically to `P1` (Table API) and bypasses `attachment.read`, decide in Stage 2 whether to merge into `P1` (documenting `sys_attachment_doc` as a high-impact target table / `attachment.read` bypass) or keep as a separate attachment-collection procedure.

### `P9`: Legacy Direct SOAP Web Service Collection
- **Mechanics**: Adversary sends `POST /{table}.do?SOAP` with a `<getRecords>` SOAP XML envelope (the same protocol layer used by ServiceNow's ODBC driver).
- **Theorized Telemetry**:
  - `syslog_transaction`: `url` shows `/{table}.do?SOAP`; SOAP action (`getRecords`) and filter predicates are inside the POST XML body and theorized to be absent from `syslog_transaction` `[?]`.
- **Merge Criterion**: Distinct servlet, protocol, and role boundary (`soap_query`, `glide.basicauth.required.soap`).

### `P10`: Report & Export Set Bulk Extraction
- **Mechanics**: Adversary creates or executes a `sys_export_set` (with `sys_export_definition` and target) or `sys_report` / `sysauto_report` to extract bulk data asynchronously (e.g., to attachment, email, or MID Server).
- **Theorized Telemetry**:
  - `sys_audit` (on `sys_export_set` / `sys_export_definition` / `sys_report` if audited) `[?]`.
  - `sys_export_history` (for Export Sets) and `sys_report_stats` (for Reports) `[?]`.
  - `syslog_transaction` for the creation/trigger API or UI call.
- **Merge Criterion**: Distinct write-backed asynchronous staging/export path.

### `P11`: Server-Side Scripted Table Extraction (`GlideRecord`)
- **Mechanics**: Privileged adversary (`admin` / `security_admin` / delegated script role) runs server-side JavaScript using `GlideRecord` via Background Scripts (`sys.scripts.do`) or a Fix Script (`sys_script_fix`) to read arbitrary tables (bypassing ACLs) and return serialized results in the response or log output.
- **Theorized Telemetry**:
  - `syslog`: `source=ScriptBackgroundCheck` for `sys.scripts.do` `[?]`.
  - `sys_audit` / `sys_script_fix`: record creation/update if using a Fix Script `[?]`.
  - `syslog_transaction`: `POST /sys.scripts.do` (script body and queried table names theorized absent from transaction logs `[?]`).
- **Merge Criterion**: Distinct internal execution engine bypassing ACLs and all external table-query endpoints.

---

## Open Empirical Questions (`[?]`) for Lab Execution

1. `[?]` **`P2` (Batch API)**: Does `POST /api/now/v1/batch` generate inner `syslog_transaction` records showing `/api/now/table/{table}`, or only one outer `/api/now/v1/batch` entry?
2. `[?]` **`P3` (Knowledge API)**: Does `GET /api/sn_km_api/knowledge/articles/{id}` write a view record to `kb_use`, and does passing `query=` write to `ts_query_kb`?
3. `[?]` **`P4` (GraphQL)**: Which default schemas are reachable in a stock PDI, and what appears in `syslog_transaction` (specifically, is the query body/operation name logged anywhere)?
4. `[?]` **`P5` (URL Processors)**: Does `syslog_transaction.url` retain `?JSONv2` / `?CSV` and `sysparm_query`, and what is `syslog_transaction.type` compared to `P1`?
5. `[?]` **`P6` (Service Portal Widget)**: What exact `url` and parameters appear in `syslog_transaction` when invoking `/api/now/sp/widget/widget-simple-list` with a `t=` parameter vs. JSON POST payload?
6. `[?]` **`P7` vs. `P8` (Attachments)**: Does `sysevent` (`attachment.read`) fire for (a) `/api/now/attachment/{id}/file`, (b) `/sys_attachment.do?sys_id={id}`, and (c) `GET /api/now/table/sys_attachment_doc`?
7. `[?]` **`P9` (SOAP)**: Does a default PDI permit `POST /kb_knowledge.do?SOAP` with `getRecords`, and what exact fields appear in `syslog_transaction`?
8. `[?]` **`P10` (Export Set / Report)**: Which of `sys_audit`, `sys_export_history`, and `sys_report_stats` record rows by default when an export definition/report is created and executed?
9. `[?]` **`P11` (Server-Side Script)**: What exact `syslog` (`ScriptBackgroundCheck`) and `syslog_transaction` fields are populated when executing a `GlideRecord` query via `sys_script_fix` or `sys.scripts.do`?
