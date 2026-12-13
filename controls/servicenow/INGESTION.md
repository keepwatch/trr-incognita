# ServiceNow Telemetry Ingestion Guide (Collection / `T1213`)

Because ServiceNow splits inbound HTTP access logging, application events, field audits, and script execution history across distinct tables—with short default table-rotation windows—reliable collection detection requires ingesting multiple complementary tables into your SIEM or data lake.

## 1. Required Telemetry Tables

| ServiceNow Table | Primary Role | Collection Coverage (`TRR013EE1`) | Critical Gaps / Notes |
| --- | --- | --- | --- |
| **`syslog_transaction`** | Inbound HTTP servlet access log | REST Table API (`A`), Batch (`B`), GraphQL (`C`), URL Export (`D`), Service Portal (`E`), Attachment REST API (`F`), Direct SOAP (`H`), Report Staging (`I`), Background Scripts (`J`) | Short table rotation; strips query params on `glide.parameter.dump.table_denylist` tables; **omits `/sys_attachment.do` downloads (`G`)**; omits JSON/XML POST bodies |
| **`sysevent`** | Platform event queue | Legacy UI attachment downloads (`G`: `name=attachment.read` with filename & parent table) | Short table rotation; **does not fire** for `/api/now/attachment/{id}/file` (`F`) or `sys_attachment_doc` (`A`) |
| **`syslog`** | System & script execution log | Background Scripts (`J`: `source=ScriptBackgroundCheck`, verbatim script), Service Portal errors (`E`), opt-in SOAP XML envelopes (`H`: `source=SOAPProcessor` when `glide.processor.debug.SOAPProcessor=true`) | High noise; does **not** receive `glide.rest.debug` or `glide.graphql.debug` output |
| **`sys_script_execution_history`** | Dedicated background script audit | Background Scripts (`J`: `executed_by`, verbatim `script`, `result`, linked `transaction`) | Covers `sys.scripts.do` runs; lower noise than `syslog` |
| **`sys_audit`** | Write-only field audit log | Write-backed report staging (`I`: `tablename=sys_report`) | Silent (`0` rows) on all stateless read operations (`A`–`H`) |
| **`sys_rate_limit_violations`** | REST API rate-limit violation log | Bulk scraping attempts hitting `sys_rate_limit_rules` ceilings (`A`, `B`, `C`, `F`) | Requires configuring `sys_rate_limit_rules` (see [`DEFENSIVE_RECOMMENDATIONS.md`](DEFENSIVE_RECOMMENDATIONS.md)); converts high-volume reads into high-signal alerts |

## 2. Ingestion Architecture Options

### Option A: ServiceNow Log Export Service (LES) *(Recommended for Production)*
- Streams `syslog_transaction`, `sysevent`, `syslog`, and **per-node JVM application logs (`localhost_log`)** asynchronously to your SIEM or cloud object storage without putting heavy `SELECT` load on the operational database.
- **Required** if you want visibility into per-node debug output (`glide.rest.debug` / `glide.graphql.debug`) for inspecting inner Batch or GraphQL bodies—though weigh node CPU/volume overhead carefully before enabling debug flags in production.

### Option B: Incremental REST Table API Polling *(Low-Cost / Starter Option)*
- Create a dedicated read-only SIEM collector user with an **`x-sn-apikey`** credential scoped strictly to a **Table API** REST API Access Policy (`api_path=now/table`, `GET` only).
- Poll each table incrementally in tight time windows using `sys_created_on` and tie-breaking on `sys_id` to prevent database timeouts:
  ```text
  GET /api/now/table/syslog_transaction?sysparm_query=sys_created_on>=2026-12-13 12:00:00^sys_created_on<2026-12-13 12:05:00^ORDERBYsys_created_on&sysparm_fields=sys_id,sys_created_on,sys_created_by,remote_ip,session,type,url,output_length,response_time&sysparm_limit=1000
  ```
- Avoid wide unfiltered queries against `syslog_transaction`, `syslog`, or `sys_audit`.

### Option C: Export Sets / MID Server
- Suitable for scheduled batch exports (`sys_export_set`) to a MID Server or SFTP/data-lake drop when near-real-time alerting is not required.

## 3. Privacy-Preserving Log Processing

ServiceNow's default `glide.parameter.dump.table_denylist` suppresses *all* URL and form-POST parameters in `syslog_transaction.url` for ~140 high-value tables (`kb_knowledge`, `sys_attachment_doc`, `sys_user`, `discovery_credentials`, `sn_hr_core_*`) to prevent raw PII/HR form inputs from leaking into logs.

Rather than trading away visibility into *which* records or attachments are accessed:
1. Keep **structural forensic metadata** intact (endpoint path, table name, HTTP method, `sysparm_fields`, `sysparm_limit`, `sysparm_offset`, export format, target `sys_id`s, and query field names).
2. Apply **field-level redaction or keyed hashing (HMAC-SHA256)** to sensitive parameter *values* (PII, credentials, HR free-text) in your log-processing or SIEM ingestion pipeline (e.g., API gateway, LES stream processor, Cribl, Vector, or Logstash) before writing to long-term SIEM storage.
