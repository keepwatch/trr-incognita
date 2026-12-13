# ServiceNow Defensive Recommendations & Hardening (`T1213` / `TRR013EE1`)

## Why Collection Detection Is Opportunistic

Reading knowledge articles, querying tickets, exporting small reports, and downloading attachments are routine everyday ServiceNow operations. Because an individual unauthorized read looks structurally identical to a legitimate read, **behavioral detection of `T1213` is inherently opportunistic**: defenders cannot reliably alert on every file download or table query without overwhelming analysts with false positives.

The highest-leverage defensive strategy is therefore **preventive hardening paired with friction that creates detection signal**:
1. **Eliminate or restrict unnecessary and opaque collection interfaces** so adversaries cannot route around visibility.
2. **Throttle bulk extraction** so any attacker attempting to harvest large volumes of records or files is forced into slow, repetitive, rate-limited requests that stand out clearly in telemetry.

---

## 1. Attack-Surface Reduction: Disable or Restrict High-Risk Interfaces

| Target Interface (`TRR013EE1` Procedure) | Why It Matters | Concrete ServiceNow Control |
| --- | --- | --- |
| **Batch REST API** (`TRR013EE1.SNOW.B`, `/api/now/v1/batch`) | Conceals all inner target table names from `syslog_transaction` (even with `glide.rest.debug=true`) and multiplies extraction throughput per HTTP request. | Create a targeted **REST API Access Policy** (`sys_api_access_policy`, `api_path=now/batch`) restricting access strictly to approved integration accounts/profiles—or deny all callers if no integrations rely on Batch API. |
| **GraphQL API** (`TRR013EE1.SNOW.C`, `/api/now/graphql`) | Hides queried tables and fields inside unlogged POST JSON bodies; `GlideRecord_Query` works out of the box for `itil` users. | Restrict `now/graphql` via `sys_api_access_policy` and tighten GraphQL ACLs (`sys_graphql_schema` / table ACLs) to only the specific schemas and roles required by Next Experience / Workspace. |
| **Raw `sys_attachment_doc` Table API** (`TRR013EE1.SNOW.A`) | Empirically readable by low-privilege `itil` users on Brazil; reconstructs attachment binaries while bypassing `sysevent` (`attachment.read`) and stripping target `sys_id` from `syslog_transaction.url`. | Add a table-scoped **REST API Access Policy** or Read ACL denying direct `sys_attachment_doc` Table API access for interactive human roles (allowing only `admin` or dedicated archival service accounts), forcing normal file downloads through audited attachment paths. |
| **Direct SOAP Web Services** (`TRR013EE1.SNOW.H`, `/{table}.do?SOAP`) | Bypasses `/api/now/*` REST API Access Policies and empirically accepts stolen browser session cookies (`JSESSIONID`) without Basic Auth or WS-Security. | Configure **SOAP API Access Policies** (`sys_soap_api_access_policy`), strip `soap_query` from human/interactive user roles, and set `glide.soap.require_ws_security = true` (or disable Direct Web Services on tables where legacy SOAP/ODBC is unused). |
| **Public Service Portal Widgets** (`TRR013EE1.SNOW.E`, `/api/now/sp/*`) | Widgets with `public=true` (such as `widget-simple-list`) accept unauthenticated `guest` requests; widgets using `GlideRecord` bypass table ACLs. | Audit `sp_widget` for `public=true`, set `public=false` wherever unauthenticated access is unnecessary, and enforce `GlideRecordSecure` instead of `GlideRecord` in custom widget server scripts. |
| **Background Scripts** (`TRR013EE1.SNOW.J`, `/sys.scripts.do`) | Bypasses table ACLs and `kb_use` via server-side `GlideRecord`. | Minimize permanent `admin` membership, require break-glass / JIT elevation for script execution, and ship `sys_script_execution_history` and `syslog` (`source=ScriptBackgroundCheck`) to your SIEM. |

---

## 2. Account Separation & Egress Pinning (Eliminate Bulk Capabilities on Human Accounts)

- **Separate interactive users from bulk/integration accounts**: Standard human accounts (`itil`, knowledge users) should never hold broad API or bulk-export roles (`soap_query`, `export_set_admin`, `report_admin`, or unrestricted Table API access).
- **Scope API keys per API and per user**: ServiceNow's `x-sn-apikey` policies (`sys_api_access_policy`) are scoped per API—bind each integration's key strictly to the specific API, HTTP methods (`GET` vs. write), and specific tables it actually requires (`apply_all_tables=false`).
- **Pin bulk/integration accounts to known source IPs**: Use **IP Address Access Control (`ip_access`)** and Adaptive Authentication policies so a stolen API key or hijacked browser cookie cannot be replayed from off-network attacker infrastructure.

---

## 3. Slow Down Bulk Exfiltration (Turning Prevention into Detection Signal)

Making it impossible to pull thousands of records or dozens of attachments in a single request does two things simultaneously: it **limits blast radius** and **forces any automated scraper to generate a loud, prolonged sequence of requests** that volumetric and violation-based detections can catch.

### A. Enforce REST API Rate Limits (`sys_rate_limit_rules`) and Alert on Violations (`sys_rate_limit_violations`)
- Define tight per-user / per-role **Rate Limit Rules (`sys_rate_limit_rules`)** for interactive users on `/api/now/table/*`, `/api/now/attachment/*`, `/api/now/v1/batch`, and `/api/now/graphql` (for example, capping hourly Attachment API and Table API requests to a normal human ceiling while giving higher, IP-pinned limits only to named integration accounts).
- **Bonus detection signal**: When a script or adversary hits a rate limit (`HTTP 429`), ServiceNow records the event in **`sys_rate_limit_violations`**. Ingesting `sys_rate_limit_violations` into your SIEM turns bulk-scraping attempts into a high-signal alert with far fewer false positives than raw read logs.

### B. Lower Synchronous UI & URL Export Row Caps (`TRR013EE1.SNOW.D`)
- ServiceNow's default list export caps allow up to **10,000 rows per single HTTP request** across CSV, Excel, XML, and JSON exports. Lower these properties in `sys_properties` to the smallest practical ceiling for interactive business use (e.g., `500`–`1,000` rows):
  - `glide.ui.export.limit`
  - `glide.csv.export.limit`
  - `glide.xlsx.export.limit`
  - `glide.xml.export.limit`
  - `glide.json.export.limit`
- Lower `glide.ui.export.warn.threshold` so larger exports are pushed through asynchronous background jobs rather than instant synchronous URL downloads, and remove list-export UI permissions from standard end-user roles where unneeded.

### C. Cap Single-Transaction Size with Transaction Quota Rules (`sysrule_quota`)
- Review and tighten **Transaction Quota Rules (`sysrule_quota`)** for REST, SOAP, and UI export transactions to bound maximum execution time, memory consumption, and response size—preventing unpaginated full-table dumps in a single transaction.

### D. Force Single-File Attachment Retrieval & Monitor Both Attachment Paths
- Restrict direct `sys_attachment_doc` Table API access (Section 1) and apply strict per-user rate limits to `/api/now/attachment/*` (`sys_rate_limit_rules`) so an adversary cannot rapidly pull attachments in bulk through the REST API.
- Monitor **both** remaining attachment telemetry surfaces together: `sysevent` (`name=attachment.read` for `/sys_attachment.do`, see [`snow_bulk_attachment_read_sysevent.yml`](../sigma/T1213/snow_bulk_attachment_read_sysevent.yml)) **and** `syslog_transaction` (`url` starting with `/api/now/attachment/` and cumulative `output_length` bytes).

---

## 4. Pair Hardening with Privacy-Preserving Telemetry

See [`INGESTION.md`](INGESTION.md) for the companion logging guidance: ingest `syslog_transaction`, `sysevent`, `syslog`, `sys_script_execution_history`, `sys_audit`, and **`sys_rate_limit_violations`**, and prefer field-level PII/secret redaction or keyed hashing in your log pipeline over relying solely on ServiceNow's whole-table `glide.parameter.dump.table_denylist`.
