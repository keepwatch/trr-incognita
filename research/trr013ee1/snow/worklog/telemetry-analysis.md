# Stage 2 Telemetry Analysis & Procedure Consolidation: TRR013EE1

- **Local ID**: `TRR013EE1`
- **External ID**: `T1213` (Data from Information Repositories)
- **Target Environment**: ServiceNow Brazil release (`glide-brazil-08-25-2026__patch2m-11-05-2026_11-18-2026_1514.zip`), default instance logging configuration
- **Execution Dates**: `2026-12-12` to `2026-12-13` (UTC)
- **Test Accounts**:
  - `t1213_user`: low-privilege test user granted `itil`, `report_user`, `soap_query` (plus REST API Key `x-sn-apikey` and temporary browser session cookie)
  - `t1213_admin`: `admin` account (REST API Key for telemetry collection, `P10` report staging, and interactive `P11` Background Script execution)
- **Raw Telemetry Location**: `research/trr013ee1/snow/telemetry/` (local, gitignored — all values below are sanitized)

---

## 1. Candidate Execution Summary

| Candidate | Endpoint / Surface Tested | Auth Mode | Outcome | Observed Telemetry Sources | Key Sanitized Indicators | Merged Into |
| --- | --- | --- | --- | --- | --- | --- |
| `P1` | `GET /api/now/table/kb_knowledge` | `x-sn-apikey` (`t1213_user`) | HTTP 200 (1 row) | `syslog_transaction` (1 row); `kb_use=0`, `sys_audit=0`, `sysevent=0` | `type="rest"`, `url="/api/now/table/kb_knowledge"` *(query params stripped)*, `output_length="142"` | `TRR013EE1.SNOW.A` |
| `P8` | `GET /api/now/table/sys_attachment_doc` | `x-sn-apikey` (`t1213_user` & `t1213_admin`) | HTTP 200 (5 chunks — **succeeded as `itil`!**) | `syslog_transaction` (1 row); **`sysevent=0`** | `type="rest"`, `url="/api/now/table/sys_attachment_doc"` *(query params stripped — target `sys_id` hidden)*, `output_length="397"` | `TRR013EE1.SNOW.A` |
| `P3` | `GET /api/now/v1/knowledge/search/facets` & `/api/sn_km_api/knowledge/articles` | `x-sn-apikey` (`t1213_user`) | `now/knowledge` HTTP 200; `sn_km_api` HTTP 401 | `syslog_transaction` (1 row); `kb_use=0`, `ts_query_kb=0` | `type="rest"`, `url="/api/now/v1/knowledge/search/facets?query=email"` | `TRR013EE1.SNOW.A` *(REST variant noted)* |
| `P2` | `POST /api/now/v1/batch` (wrapping Table API GET) | `x-sn-apikey` (`t1213_user`) | HTTP 200 (`sub=200`, 192B) | `syslog_transaction` (**1 row only**); `kb_use=0` | **`type="batch_rest"`**, `url="/api/now/v1/batch?"`, `output_length="1196"`. **Zero child rows** for `kb_knowledge` | `TRR013EE1.SNOW.B` |
| `P4` | `POST /api/now/graphql` (`GlideRecord_Query`) | `x-sn-apikey` (`t1213_user`) | HTTP 200 (live `kb_knowledge` JSON) | `syslog_transaction` (1 row); `kb_use=0`, `syslog=0` | `type="rest"`, `url="/api/now/graphql?"`, `output_length="191"`. Query & table name absent | `TRR013EE1.SNOW.C` |
| `P5a` | `GET /kb_knowledge_list.do?JSONv2` | Session Cookie (`t1213_user`) | HTTP 200 (1 row, 1,454B) | `syslog_transaction` (1 row); `sys_export_set_log=0`, `kb_use=0` | **`type="json"`**, `url="/kb_knowledge_list.do"` *(query params stripped)* | `TRR013EE1.SNOW.D` |
| `P5b` / `P5c` | `GET /kb_knowledge_list.do?CSV` & `?XML` | Session Cookie (`t1213_user`) | HTTP 200 | `syslog_transaction` (1 row each); `sys_export_set_log=0`, `kb_use=0` | **`type="export"`**, `url="/kb_knowledge_list.do"` *(query params stripped)* | `TRR013EE1.SNOW.D` |
| `P6` | `GET /api/now/sp/page?id=list&table=kb_knowledge` & `POST /api/now/sp/widget/{sys_id}` | `x-sn-apikey` (`t1213_user`) & unauth (`guest`) | `page` HTTP 200 (39,483B); `widget` HTTP 201 (auth & `guest`) | `syslog_transaction` (3 rows); `syslog` (2 rows); `kb_use=0` | `type="rest"`, `url="/api/now/sp/page?id=list&table=kb_knowledge"` *(params kept)*; `syslog`: `ServletErrorListener` | `TRR013EE1.SNOW.E` |
| `P7a` | `GET /api/now/attachment/{sys_id}/file` | `x-sn-apikey` (`t1213_user`) | HTTP 200 (106,879B PNG) | `syslog_transaction` (1 row); **`sysevent=0`**, `sys_audit=0` | `type="rest"`, `url="/api/now/attachment/{sys_id}/file?"`, `output_length="106879"` | `TRR013EE1.SNOW.F` |
| `P7b` | `GET /sys_attachment.do?sys_id={sys_id}` | Session Cookie (`t1213_user`) | HTTP 200 (106,879B PNG) | **`sysevent` (1 row)**; **`syslog_transaction=0`**, `sys_audit=0` | `sysevent`: `name="attachment.read"`, `table="sys_attachment"`, `instance="{sys_id}"`, `parm1="{file_name}"`, `parm2="{parent_table}"` | `TRR013EE1.SNOW.G` |
| `P9` | `POST /kb_knowledge.do?SOAP` (`getRecords`) | Session Cookie (`t1213_user`) | HTTP 200 (`records=True`, 2,019B) | `syslog_transaction` (1 row); `kb_use=0`, `sysevent=0` | **`type="soap"`**, `url="/kb_knowledge.do"` *(`?SOAP` and XML filters absent)*, `output_length="2019"` | `TRR013EE1.SNOW.H` |
| `P10` | `POST` & `DELETE /api/now/table/sys_report` | `x-sn-apikey` (`t1213_admin`; `t1213_user` got 403) | HTTP 201 (created & cleaned up) | `syslog_transaction` (2 rows); **`sys_audit` (2 rows)** | `sys_audit`: `tablename="sys_report"`, `fieldname="name"`, `newvalue="ATOMIC_T1213_P10_TEST_REPORT"` (+ `DELETED` on cleanup) | `TRR013EE1.SNOW.I` |
| `P11` | `POST /sys.scripts.do` (`GlideRecord('kb_knowledge')`) | Interactive admin session (`t1213_admin`) | Success (`ATOMIC_T1213_P11_COUNT=5`) | `syslog` (2 rows); `syslog_transaction` (2 rows); **`sys_script_execution_history` (1 row)**; `kb_use=0` | Full verbatim script body recorded in `syslog` (`source="ScriptBackgroundCheck"`), `syslog_transaction` (`type="other"`, `url="/sys.scripts.do?...&script=..."`), AND `sys_script_execution_history` (`script`, `result`, `transaction`) | `TRR013EE1.SNOW.J` |

*(Baseline comparison `P3c`: `GET /kb_view.do?sys_kb_id={sys_id}` via `t1213_user` session cookie logged `syslog_transaction` with `type="form"`, `url="/kb_view.do?sys_kb_id={sys_id}"`, `output_length="22497"`.)*

---

## 2. Candidate-to-Procedure Consolidation Decisions

| Canonical Procedure | Title | Source Candidates | Consolidation Rationale (Essential Operations & Telemetry) |
| --- | --- | --- | --- |
| `TRR013EE1.SNOW.A` | REST Table API Collection | `P1`, `P8`, `P3` | `P1` (`kb_knowledge`) and `P8` (`sys_attachment_doc`) traverse the identical REST Table API handler (`syslog_transaction`: `type="rest"`, `url="/api/now/table/{table}"`, query params stripped, `sysevent=0`, `sys_audit=0`). Merging `P8` into `A` keeps procedures tied to execution paths while explicitly documenting `sys_attachment_doc` as an `attachment.read`-bypassing target table. Domain REST read endpoints (`P3` `/api/now/v1/knowledge/...`) share `type="rest"` telemetry with `kb_use=0` and `ts_query_kb=0`. |
| `TRR013EE1.SNOW.B` | REST Batch API Encapsulated Collection | `P2` | Kept distinct from `A`: hits the Batch REST dispatcher (`type="batch_rest"`, `url="/api/now/v1/batch?"`) and emits **zero** child `syslog_transaction` rows for encapsulated Table API `GET`s, hiding target table names from URL logs. |
| `TRR013EE1.SNOW.C` | GraphQL API Query Collection | `P4` | Kept distinct from `A`: executes via the GraphQL resolver (`GlideRecord_Query`) over `POST /api/now/graphql`, emitting only `url="/api/now/graphql?"` with `type="rest"` and hiding both queried tables and fields. |
| `TRR013EE1.SNOW.D` | Direct URL Export Processor Collection | `P5a`, `P5b`, `P5c` | Merged `?JSONv2`, `?CSV`, and `?XML` into one URL-list-processor procedure: all three bypass `/api/now/*` REST Access Policies (rejecting `x-sn-apikey`), require session/Basic auth, hit `/{table}_list.do` (stripping query params in `syslog_transaction.url`), and log `type="json"` (`?JSONv2`) or `type="export"` (`?CSV`/`?XML`). |
| `TRR013EE1.SNOW.E` | Service Portal Page and Widget Collection | `P6` | Kept distinct: executes server-side Service Portal widget/page scripts (`/api/now/sp/page`, `/api/now/sp/widget/{sys_id}`), preserves query parameters in `syslog_transaction.url`, emits `syslog` (`ServletErrorListener`) when `portalId` is omitted, and exposes `public=true` widgets to unauthenticated `guest` callers. |
| `TRR013EE1.SNOW.F` | Attachment REST API Download | `P7a` | Kept distinct from `G` (`P7b`): downloads binary attachments via `/api/now/attachment/{sys_id}/file` logging ONLY `syslog_transaction` (`type="rest"`, `output_length=<bytes>`) with **`sysevent=0`** (`attachment.read` does not fire). |
| `TRR013EE1.SNOW.G` | Legacy UI Attachment Processor Download | `P7b` | Kept distinct from `F` (`P7a`): downloads the exact same binary via `/sys_attachment.do?sys_id={sys_id}` (rejecting `x-sn-apikey`), generating **inverse telemetry** — logs ONLY `sysevent` (`name="attachment.read"`, filename, parent table) and **zero `syslog_transaction` rows**. |
| `TRR013EE1.SNOW.H` | Direct SOAP Web Service Collection | `P9` | Kept distinct: invokes the legacy SOAP servlet (`POST /{table}.do?SOAP`), authenticates with a hijacked browser session cookie (rejecting `x-sn-apikey`), and logs `syslog_transaction` with `type="soap"` and `url="/{table}.do"` (XML action/filters absent). |
| `TRR013EE1.SNOW.I` | Report Definition Staging and Extraction | `P10` | Kept distinct: write-backed collection/staging mechanism that creates persistent metadata (`sys_report`), uniquely triggering **`sys_audit`** records (`tablename="sys_report"`, `fieldname="name"`/`DELETED`) in addition to `syslog_transaction`. |
| `TRR013EE1.SNOW.J` | Server-Side Scripted Table Extraction | `P11` | Kept distinct: privileged internal `GlideRecord` execution (`sys.scripts.do`) bypassing table ACLs and REST/UI query routers, logging verbatim script source across `syslog` (`ScriptBackgroundCheck`), `syslog_transaction` (`type="other"`), and `sys_script_execution_history`. |

---

## 3. Empirical Answers to Stage 1 `[?]` Questions

1. **Batch API (`P2`)**: `POST /api/now/v1/batch` logs **only one outer row** in `syslog_transaction` (`type="batch_rest"`, `url="/api/now/v1/batch?"`) — **no child rows** are logged for inner Table API requests. Target table names are hidden. Additionally, `sys_api_access_policy.api_path` matches `now/batch` (omitting `v1/`).
2. **Knowledge API (`P3`)**: `/api/now/v1/knowledge/search/facets` logged `syslog_transaction` (`type="rest"`) with `kb_use=0` and `ts_query_kb=0`. `/api/sn_km_api/knowledge/articles` returned HTTP 401 under the `now/knowledge` API Key policy.
3. **GraphQL (`P4`)**: `GlideRecord_Query` on `kb_knowledge` succeeded (`HTTP 200`) as an `itil` user via `x-sn-apikey`, logging only `url="/api/now/graphql?"` (`type="rest"`) with zero visibility into the GraphQL query or target table.
4. **URL Export Processors (`P5`)**: `syslog_transaction.url` strips `?JSONv2`, `?CSV`, `?XML`, and `sysparm_record_count`, logging only `/{table}_list.do`. However, `syslog_transaction.type` distinguishes `?JSONv2` (`"json"`) from `?CSV`/`?XML` (`"export"`), both distinct from REST (`"rest"`).
5. **Service Portal (`P6`)**: Unlike Table API, `GET /api/now/sp/page?id=list&table=kb_knowledge` and `POST /api/now/sp/widget/{sys_id}?t=kb_knowledge` **retained** their query parameters in `syslog_transaction.url`. `widget-simple-list` (`public=true`) accepted unauthenticated `POST` requests as `guest`.
6. **Attachment Telemetry Split (`P7a` vs. `P7b` vs. `P8`)**:
   - `P7a` (`/api/now/attachment/{id}/file`): `syslog_transaction` = **Yes** (`type="rest"`, `sys_id` in URL); `sysevent` (`attachment.read`) = **No**.
   - `P7b` (`/sys_attachment.do?sys_id={id}`): `syslog_transaction` = **No**; `sysevent` (`attachment.read`) = **Yes** (`parm1` = filename, `parm2` = parent table).
   - `P8` (`/api/now/table/sys_attachment_doc`): `syslog_transaction` = **Yes** (`type="rest"`, query string stripped so target `sys_id` is hidden); `sysevent` (`attachment.read`) = **No**. Succeeded as low-privilege `itil` user.
7. **Direct SOAP (`P9`)**: `POST /kb_knowledge.do?SOAP` succeeded (`HTTP 200`, live XML records) using only a standard browser session cookie (`t1213_user`), logging `type="soap"` and `url="/kb_knowledge.do"` (`?SOAP` and XML body omitted).
8. **Reporting & Export Tables (`P10`)**: On ServiceNow Brazil, the tables are named **`report_stats`**, **`report_stats_executions`**, and **`sys_export_set_log`** (not `sys_report_stats` / `sys_export_history`). Creating/deleting a `sys_report` via Table API logged `sys_audit` rows by default (`tablename="sys_report"`).
9. **Background Scripts (`P11`)**: Contrary to older third-party commentary, Brazil natively logs the **full verbatim script source** in three places: `syslog` (`source="ScriptBackgroundCheck"`), `syslog_transaction` (`type="other"`, `url="/sys.scripts.do?...&script=..."` with `sysparm_ck` partially redacted), and **`sys_script_execution_history`** (`executed_by`, `script`, `result`, `transaction`).

---

## 4. Confirmed Platform & Authentication Findings

- **Token-Based Auth (`x-sn-apikey`) Scope Boundary**: Cannot be attached to the Global REST API Policy; must be bound per-API in `sys_api_access_policy` using unversioned `api_path` values (`now/table`, `now/batch`, `now/attachment`, `now/graphql`, `now/sp`). Rejected (`HTTP 401` or `/session_timeout.do` redirect) by all legacy `*.do` processors (`_list.do`, `sys_attachment.do`, `.do?SOAP`, `sys.scripts.do`).
- **Query String Stripping in `syslog_transaction.url` (`glide.parameter.dump.table_denylist`)**: Empirically traced to the out-of-the-box system property `glide.parameter.dump.table_denylist` (~140 sensitive tables, including `kb_knowledge`, `kb_knowledge_base`, `sys_attachment`, `sys_attachment_doc`, `sys_attachment_doc_v2`, `sys_user`, `discovery_credentials`, `sys_audit`, `sys_email`, `sys_journal_field`, and `sn_hr_core_*` / `sn_hr_er_*`). Control test against `incident` (not on the denylist) preserved full query strings (`url="/api/now/table/incident?sysparm_query=active=true&sysparm_limit=1"`), whereas `kb_knowledge` and `sys_attachment_doc` (on the denylist) stripped all query parameters.

---

## 5. Opt-In Debug & Telemetry Toggle Comparison (Default vs. Enabled)

To evaluate whether opt-in ServiceNow debug properties close the default blind spots, four properties were enabled simultaneously in a controlled run (`telemetry/optin_debug/`), key blind-spot paths were re-executed, and all four properties were immediately reverted:

- `glide.rest.debug = true` *(created, deleted on revert)*
- `glide.graphql.debug = true` *(existing, defaulted to `false`; reverted to `false`)*
- `glide.sp.debug = true` *(existing, defaulted to `false`; reverted to `false`)*
- `glide.processor.debug.SOAPProcessor = true` *(created, deleted on revert)*

| Procedure / Path | Opt-In Toggle Tested | Default Database Telemetry | With Toggle Enabled (Database Tables: `syslog`, `syslog_transaction`, `sysevent`) | Where Opt-In Detail Goes / Operational Trade-Off |
| --- | --- | --- | --- | --- |
| **`A` (`kb_knowledge`, `sys_attachment_doc`)** | `glide.rest.debug=true` | `syslog_transaction` (`type="rest"`, query params stripped due to `glide.parameter.dump.table_denylist`) | **Unchanged** — `0` REST debug rows in `syslog`, query params still stripped | Writes to per-node JVM files (`localhost_log`), not database tables; requires Application Node Log / Log Export Service (LES) + high perf cost. Removing tables from `glide.parameter.dump.table_denylist` exposes URL params in `syslog_transaction` at the cost of logging sensitive query inputs. |
| **`B` (Batch `/api/now/v1/batch`)** | `glide.rest.debug=true` | `syslog_transaction` (1 outer `type="batch_rest"` row, `0` child rows) | **Unchanged** — still `0` child rows and `0` REST debug rows in `syslog` | Inner sub-request bodies do **not** enter database tables even with `glide.rest.debug=true`; requires node-log streaming (LES) or external TLS-inspecting proxy/gateway. |
| **`C` (GraphQL `/api/now/graphql`)** | `glide.graphql.debug=true` + `glide.rest.debug=true` | `syslog_transaction` (`type="rest"`, `url="/api/now/graphql?"`, query hidden) | **Unchanged** — `0` GraphQL debug rows in `syslog`; query & table remain absent from DB tables | Writes only to per-node JVM logs (`localhost_log`), not `syslog` / `syslog_transaction`. |
| **`E` (Service Portal `/api/now/sp/page`)** | `glide.sp.debug=true` | `syslog_transaction` (params kept) + `syslog` (`ServletErrorListener`) | **Unchanged** in `syslog` / `syslog_transaction` | No additional DB-table visibility into internal widget queries. |
| **`F` (Attachment REST API)** | `glide.rest.debug=true` | `syslog_transaction` (`type="rest"`, `output_length`); `sysevent=0` | **Unchanged** — still `0` `sysevent` (`attachment.read`) rows and `0` REST debug rows in `syslog` | No native property made `/api/now/attachment/{id}/file` emit `attachment.read`. |
| **`H` (Direct SOAP `POST /{table}.do?SOAP`)** | `glide.processor.debug.SOAPProcessor=true` | `syslog_transaction` (`type="soap"`, `url="/{table}.do"`); `syslog=0` | **IMPROVED** — **`syslog` logged the complete untruncated SOAP XML envelope** (`source="SOAPProcessor"`, `sys_created_by=<user>`) | Directly queryable in `syslog` and exportable to SIEMs without node-log streaming; weigh volume/payload sensitivity on high-SOAP instances. |

### Privacy-Preserving Logging Note (`glide.parameter.dump.table_denylist`)

`glide.parameter.dump.table_denylist` (`"List of tables, comma separated, to be redacted when logging"`) protects against inbound `GET` search predicates and Classic UI `application/x-www-form-urlencoded` `POST` form fields (HR data, PII, credentials) leaking in plaintext into `syslog_transaction.url`. However, whole-table parameter suppression removes non-sensitive forensic context (`sysparm_fields`, `sysparm_limit`, target attachment `sys_id`s, export format flags) on the exact tables adversaries prioritize.

**Recommendation**: Where compliance and architecture permit, preserve the secret- and PII-protection objective at the **log-processing / ingestion layer** (gateway, LES stream processor, or SIEM ingest pipeline) by **selectively stripping or keyed-hashing sensitive parameter values** (PII, credentials, HR free text) while retaining structural metadata (target table, `sys_id`, requested columns, query field names, pagination, and export format). This avoids trading away detection visibility on high-value tables to protect raw field values.

---

## 6. Sanitized Field Observations (for DDMs)

### `TRR013EE1.SNOW.A` (REST Table API — `kb_knowledge` & `sys_attachment_doc`)
```json
{
  "table": "syslog_transaction",
  "type": "rest",
  "url": "/api/now/table/kb_knowledge",
  "sys_created_by": "t1213_user",
  "output_length": "142",
  "remote_ip": "203.0.113.10"
}
```

### `TRR013EE1.SNOW.B` (REST Batch API)
```json
{
  "table": "syslog_transaction",
  "type": "batch_rest",
  "url": "/api/now/v1/batch?",
  "sys_created_by": "t1213_user",
  "output_length": "1196"
}
```

### `TRR013EE1.SNOW.C` (GraphQL API)
```json
{
  "table": "syslog_transaction",
  "type": "rest",
  "url": "/api/now/graphql?",
  "sys_created_by": "t1213_user",
  "output_length": "191"
}
```

### `TRR013EE1.SNOW.D` (Direct URL Export Processors)
```json
{
  "table": "syslog_transaction",
  "type": "json | export",
  "url": "/kb_knowledge_list.do",
  "sys_created_by": "t1213_user",
  "output_length": "1454"
}
```

### `TRR013EE1.SNOW.E` (Service Portal Page / Widget)
```json
{
  "table": "syslog_transaction",
  "type": "rest",
  "url": "/api/now/sp/page?id=list&table=kb_knowledge",
  "sys_created_by": "t1213_user",
  "output_length": "39483"
}
```

### `TRR013EE1.SNOW.F` (Attachment REST API)
```json
{
  "table": "syslog_transaction",
  "type": "rest",
  "url": "/api/now/attachment/003a3ef24ff1120031577d2ca310c74b/file?",
  "sys_created_by": "t1213_user",
  "output_length": "106879"
}
```

### `TRR013EE1.SNOW.G` (Legacy UI Attachment Processor — `sys_attachment.do`)
```json
{
  "table": "sysevent",
  "name": "attachment.read",
  "table_field": "sys_attachment",
  "instance": "003a3ef24ff1120031577d2ca310c74b",
  "parm1": "sample_attachment.png",
  "parm2": "sys_product_help",
  "user_name": "t1213_user"
}
```

### `TRR013EE1.SNOW.H` (Direct SOAP Web Service)
```json
{
  "table": "syslog_transaction",
  "type": "soap",
  "url": "/kb_knowledge.do",
  "sys_created_by": "t1213_user",
  "output_length": "2019"
}
```

### `TRR013EE1.SNOW.I` (Report Definition Staging)
```json
{
  "table": "sys_audit",
  "tablename": "sys_report",
  "fieldname": "name",
  "newvalue": "ATOMIC_T1213_P10_TEST_REPORT",
  "user": "t1213_admin"
}
```

### `TRR013EE1.SNOW.J` (Server-Side Background Script — `sys.scripts.do`)
```json
{
  "syslog": {
    "source": "ScriptBackgroundCheck",
    "sys_created_by": "t1213_admin",
    "message": "Background Script run by: t1213_admin on app00000.service-now.com:dev00000\nvar gr = new GlideRecord('kb_knowledge');..."
  },
  "syslog_transaction": {
    "type": "other",
    "url": "/sys.scripts.do?runscript=Run script&sysparm_ck=0516e...6ad8b (length=72)&...&script=var gr = new GlideRecord('kb_knowledge');..."
  },
  "sys_script_execution_history": {
    "executed_by": "t1213_admin_sys_id",
    "script": "var gr = new GlideRecord('kb_knowledge');...",
    "result": "*** Script: ATOMIC_T1213_P11_COUNT=5",
    "transaction": "syslog_transaction_sys_id"
  }
}
```
