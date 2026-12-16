# ServiceNow Telemetry Ingestion Guide (Platform-Wide: `T1213`, `T1552`+)

Because ServiceNow splits inbound HTTP access logging, Global Search terms, application events, field audits, KMF cryptographic errors, script execution history, and per-node JVM logs across distinct surfaces—with short default table-rotation windows—reliable security monitoring requires ingesting multiple complementary tables into your SIEM or data lake.

## 1. Required Telemetry Tables

| ServiceNow Table / Source | Primary Role | Technique Coverage (`TRR013EE1` / `TRR22BC53`) | Critical Gaps / Caveats (Empirically Verified on Brazil) |
| --- | --- | --- | --- |
| **`syslog_transaction`** | Inbound HTTP servlet access log | REST Table API, Batch (`type=batch_rest`), GraphQL (`url=/api/now/graphql?`), URL Export (`json`/`export`), Service Portal, Attachment REST API, Global Search, Direct SOAP, Report Staging, Background Scripts (`type=other`) | Short table rotation; strips query params on `glide.parameter.dump.table_denylist` tables (155 tables + child inheritance); **omits `/sys_attachment.do` downloads**; omits JSON/XML POST bodies; **records `http_response_code=200` even on Table API `HTTP 403` ACL denials (`output_length=0` is the failure indicator)** |
| **`ts_query`** | Global Zing Search audit log | Global Search secret hunting (`TRR22BC53.SNOW.A`: `search_term`, `user`, `sys_created_by`) | Populated **only** by `/api/now/globalsearch/search`; bypassed by Table API `123TEXTQUERY321`, Table API `LIKE`, Batch, GraphQL, and Background Scripts |
| **`sysevent`** | Platform event queue | Legacy UI attachment downloads (`TRR013EE1.SNOW.G`: `name=attachment.read` with filename & parent table) | Short table rotation; **does not fire** for `/api/now/attachment/{id}/file` or raw `sys_attachment_doc` reads; does not log Table API `HTTP 403` ACL denials |
| **`syslog`** | System, script & KMF error log | Background Scripts (`source=ScriptBackgroundCheck`, verbatim script), KMF `Password2` decryption denials (`source=com.glide.ui.ServletErrorListener`, `level=2`, `KB1112530`), Service Portal errors, opt-in SOAP XML envelopes (`source=SOAPProcessor` when `glide.processor.debug.SOAPProcessor=true`) | High noise; does **not** receive `glide.rest.debug` or `glide.graphql.debug` output; does not log REST Table API `Password2` decryption or Table API `HTTP 403` ACL denials |
| **`sys_script_execution_history`** | Dedicated background script audit | Background Scripts (`executed_by`, verbatim `script`, `result`, linked `transaction`) | Covers `sys.scripts.do` runs; lower noise than `syslog` |
| **`sys_audit`** | Write-only field audit log | Write-backed staging (`tablename=sys_report`) and credential/config modifications | Silent (`0` rows) on all stateless read operations (including `Password2` REST reads) |
| **`sys_rate_limit_violations`** | REST API rate-limit violation log | Bulk scraping or credential-sweep bursts hitting `sys_rate_limit_rules` ceilings | Requires configuring `sys_rate_limit_rules` (see [`DEFENSIVE_RECOMMENDATIONS.md`](DEFENSIVE_RECOMMENDATIONS.md)); converts high-volume reads into high-signal alerts |
| **Node Logs (`v_logfiles`: `localhost_log.*.txt`, `security_log_0.txt`)** | Per-node JVM & security (`SECLOG`) text files | `security_log_0.txt` captures logins, password resets, `BACKGROUND_SCRIPT_EXECUTION`, `PPROCESS_ACCESS_DENIED`; `localhost_log` with `glide.graphql.debug=true` reveals GraphQL tables & fields (`graphql_fields="GlideRecord_Query/<table>"`) | Not in queryable DB tables; `localhost_log` is ~165 MB/day uncompressed (~97 MB `.gz`) idle; **`glide.graphql.debug=true` still scrubs `queryConditions` (`<scrubbed>`)**; `security_log_0.txt` omits REST `403` ACL denials and GraphQL; requires **LES** for SIEM streaming |

## 2. Ingestion Architecture Options

### Option A: ServiceNow Log Export Service (LES) *(Recommended for Production)*
- Streams `syslog_transaction`, `ts_query`, `sysevent`, `syslog`, and **per-node JVM application logs (`localhost_log`, `security_log_0.txt`)** asynchronously to your SIEM or cloud object storage without putting heavy `SELECT` load on the operational database.
- **Required** if you want ServiceNow-native ingestion of per-node debug traces (`glide.graphql.debug=true` exposes GraphQL target tables & columns in `localhost_log`, though `queryConditions` remains `<scrubbed>`)—weigh node CPU and ~165 MB/day+ uncompressed log volume carefully before enabling debug flags in production.

### Option B: Incremental REST Table API Polling *(Low-Cost / Starter Option)*
- Create a dedicated read-only SIEM collector user with an **`x-sn-apikey`** credential scoped strictly to a **Table API** REST API Access Policy (`api_path=now/table`, `GET` only, `apply_all_tables=false` limited to the required log tables).
- Poll each table incrementally in tight time windows using `sys_created_on` and tie-breaking on `sys_id` to prevent database timeouts:
  ```text
  GET /api/now/table/syslog_transaction?sysparm_query=sys_created_on>=2026-12-13 12:00:00^sys_created_on<2026-12-13 12:05:00^ORDERBYsys_created_on&sysparm_fields=sys_id,sys_created_on,sys_created_by,remote_ip,session,type,http_response_code,url,output_length,response_time&sysparm_limit=1000
  ```
- Avoid wide unfiltered queries against `syslog_transaction`, `syslog`, or `sys_audit`.

### Option C: External TLS-Inspecting API Gateway / Reverse Proxy *(Best for Batch & GraphQL Body Visibility)*
- Because neither `syslog_transaction` nor `syslog` records JSON POST bodies for `/api/now/v1/batch` or `/api/now/graphql` (and zero GraphQL log tables exist in the database), inspecting inbound `/api/now/*` traffic at an API gateway or reverse proxy provides query-body and sub-request visibility without enabling high-overhead JVM debug flags on ServiceNow nodes.

## 3. Privacy-Preserving Log Processing (`glide.parameter.dump.table_denylist`)

Rather than leaving all 155 default tables redacted in `syslog_transaction.url`—which blinds defenders to secret-hunting queries, attachment filename searches, and bulk export parameters on high-value tables—follow the exact **11-table removal list, field/value scrubbing & HMAC-SHA256 keyed-hashing specification, and pipeline transformation example** in [`DEFENSIVE_RECOMMENDATIONS.md §2`](DEFENSIVE_RECOMMENDATIONS.md#2-closing-glideparameterdumptable_denylist-blind-spots-safely).
