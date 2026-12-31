# ServiceNow Defensive Recommendations & Hardening

## Why Detection Without Hardening Is Opportunistic

Across ServiceNow collection, credential access, and server-side script execution, **detection without hardening is inherently opportunistic**: most techniques include adversary paths that either blend into routine operations or evade native database logging altogether. For example:

- **Opaque or unlogged interfaces**: Batch (`/api/now/v1/batch`) and GraphQL (`/api/now/graphql`) hide queried tables and search parameters inside unlogged POST bodies, `/sys_attachment.do` and `/xmlhttp.do` omit `syslog_transaction`, and Run Once `sys_trigger` jobs bypass `sys_update_xml` and self-delete on completion.
- **Redacted parameters**: `glide.parameter.dump.table_denylist` strips URL query parameters on 155 tables (including `sys_attachment`, `kb_knowledge`, `sys_email`, and `discovery_credentials`).
- **Routine operational overlap**: Individual Table API reads, Global Searches, and attachment downloads look structurally identical to legitimate user and integration traffic.

Defenders must therefore **harden the platform first**—eliminating unnecessary blind-spot interfaces, scoping API policies and delegated scripting roles, and closing deliberate telemetry gaps—or explicitly **risk-accept** the remaining blind spots:

1. **Eliminate or restrict opaque and legacy interfaces** (Batch API, GraphQL, Direct SOAP, raw `sys_attachment_doc`, public widgets, and direct REST writes to script tables) so adversaries are forced onto observable chokepoints.
2. **Throttle bulk extraction** so automated scraping or credential sweeps trigger explicit rate-limit violations (`sys_rate_limit_violations`).
3. **Close telemetry blind spots intentionally** (`glide.parameter.dump.table_denylist` tuning with pipeline scrubbing, external gateway inspection for opaque POST APIs, and Log Export Service streaming for per-node logs).

---

## 1. Attack-Surface Reduction: Disable or Restrict High-Risk Interfaces

| Target Interface | Why It Matters | Concrete ServiceNow Control |
| --- | --- | --- |
| **Batch REST API** (`TRR013EE1.SNOW.B`, `TRR22BC53.SNOW.E`, `/api/now/v1/batch`) | Conceals all inner target table names and secret-search predicates from `syslog_transaction` (even with `glide.rest.debug=true`) and multiplies extraction throughput per HTTP request. | See Section 1A below: lock down `api_path=now/batch` via `sys_api_access_policy` (dedicated auth profile + `enforce_for_interactive_session=true`), apply tight `sys_rate_limit_rules`, cap payload sizes (`glide.rest.batch.max.inputSize` / `max.outputSize`), and set `glide.uxf.disable_rest_batching=true` if UXF client batching is not required. |
| **GraphQL API** (`TRR013EE1.SNOW.C`, `TRR22BC53.SNOW.F`, `/api/now/graphql`) | Hides queried tables, fields, and `queryConditions` predicates inside unlogged POST JSON bodies; **zero GraphQL log tables exist in the database** and `glide.graphql.debug=true` writes only to per-node JVM `localhost_log` files. | Restrict `now/graphql` via `sys_api_access_policy`, keep schema introspection disabled (`glide.graphql.introspection_enabled=false` and `glide.graphql.glide_record_schema.introspection_enabled=false`), tighten table/schema ACLs (`sys_graphql_schema`), and inspect GraphQL POST bodies at an external API gateway or stream JVM node logs via **Log Export Service (LES)**. |
| **Credential Stores over REST Table API** (`TRR22BC53.SNOW.C`, `discovery_credentials`, `sys_auth_profile_basic`, `oauth_entity`, `api_key_credentials`) | Empirically, `admin` REST Table API reads **transparently decrypt `Password2` fields to cleartext** in JSON `value` with zero KMF denial, zero `syslog` entry, and zero `sys_audit` read log. | Bind `admin` and `credential_admin` API keys to table-scoped **REST API Access Policies** (`apply_all_tables=false`) excluding credential stores unless an integration strictly requires them; enforce IP pinning (`ip_access`) and MFA/JIT elevation on `admin` accounts; audit `oauth_entity` read ACLs to ensure `client_secret` remains field-protected. |
| **Raw `sys_attachment_doc` Table API** (`TRR013EE1.SNOW.A`) | Empirically readable by low-privilege `itil` users on Brazil; reconstructs attachment binaries while bypassing `sysevent` (`attachment.read`) and stripping target `sys_id` from `syslog_transaction.url`. | Add a table-scoped **REST API Access Policy** or Read ACL denying direct `sys_attachment_doc` Table API access for interactive human roles (allowing only `admin` or dedicated archival service accounts), forcing normal file downloads through audited attachment paths. |
| **Direct SOAP Web Services** (`TRR013EE1.SNOW.H`, `/{table}.do?SOAP`) | Bypasses `/api/now/*` REST API Access Policies and empirically accepts stolen browser session cookies (`JSESSIONID`) without Basic Auth or WS-Security. | Configure **SOAP API Access Policies** (`sys_soap_api_access_policy`), strip `soap_query` from human/interactive user roles, and set `glide.soap.require_ws_security = true` (or disable Direct Web Services on tables where legacy SOAP/ODBC is unused). Note: opt-in `glide.processor.debug.SOAPProcessor=true` writes complete incoming SOAP XML envelopes directly to `syslog` (`source=SOAPProcessor`, `sys_created_by=<user>`). |
| **Public Service Portal Widgets** (`TRR013EE1.SNOW.E`, `/api/now/sp/*`) | Widgets with `public=true` (such as `widget-simple-list`) accept unauthenticated `guest` requests; widgets using `GlideRecord` bypass table ACLs. | Audit `sp_widget` for `public=true`, set `public=false` wherever unauthenticated access is unnecessary, and enforce `GlideRecordSecure` instead of `GlideRecord` in custom widget server scripts. |
| **Background Scripts** (`TRR013EE1.SNOW.J`, `TRR22BC53.SNOW.D`, `/sys.scripts.do`) | Bypasses table ACLs via server-side `GlideRecord`. On Brazil, KMF blocks `getDecryptedValue()` by default (`KB1112530`) and `GlideEncrypter` throws `SecurityException` (`KB1320986`), but cleartext tables remain exposed. | Minimize permanent `admin` membership, require break-glass / JIT elevation for script execution, avoid approving broad `sys_kmf_crypto_caller_policy` exemptions for global scripts, and ship `sys_script_execution_history` and `syslog` (`ScriptBackgroundCheck` + `ServletErrorListener` KMF denials) to your SIEM. |

### 1A. Disabling or Restricting the REST Batch API (`/api/now/v1/batch`)

Because `/api/now/v1/batch` is a core platform REST endpoint (not a Scripted REST API record in `sys_ws_definition`), disabling or scoping it uses four complementary controls:

1. **Restrict or block callers via REST API Access Policy (`sys_api_access_policy`)**:
   - Navigate to **System Web Services > API Access Policies > REST API Access Policies** (`sys_api_access_policy`).
   - Create an active policy targeting `api_path = now/batch` (unversioned path) with `apply_all_methods = true`, `apply_all_resources = true`, and `apply_all_versions = true`.
   - Bind **only** an approved Inbound Authentication Profile (for example, an API Key or OAuth profile assigned strictly to named integration service accounts). Because active REST API Access Policies reject unmatched authentication schemes, binding `now/batch` to a locked-down profile—or an unassigned profile if Batch is unused—blocks unauthorized accounts (`itil` users, stolen browser sessions, or general API keys) from calling `/api/now/v1/batch`.
   - Set **`enforce_for_interactive_session = true`** (*Block interactive sessions*) to stop browser-cookie callers from using `/api/now/v1/batch` unless Next Experience workspaces depend on it.
2. **Enforce per-user / per-role quotas via Rate Limit Rules (`sys_rate_limit_rules`)**:
   - Navigate to **System Web Services > REST > Rate Limit Rules** (`sys_rate_limit_rules`).
   - Create rules scoped to `api = Batch API` and specific `role` (e.g., `itil`, `snc_internal`) or `user` values with restrictive hourly `requests` ceilings; violations automatically generate `HTTP 429` records in `sys_rate_limit_violations`.
3. **Disable client-side UXF REST batching (where applicable)**:
   - Set `sys_properties` **`glide.uxf.disable_rest_batching = true`** to stop Next Experience / UXF clients from batching requests (for example, when deploying Edge Encryption or TLS inspection proxies that must see individual REST requests). Note that inbound `sys_api_access_policy` enforcement is still required to block external clients calling `POST /api/now/v1/batch` directly.
4. **Cap payload size & understand inner-API scoping**:
   - Lower `glide.rest.batch.max.inputSize` (default 5 MB) and `glide.rest.batch.max.outputSize` in `sys_properties` to shrink single-call extraction volume.
   - ServiceNow does **not** provide a separate inner-URI allowlist on the Batch wrapper itself; instead, every inner sub-request is enforced against **that inner API's own `sys_api_access_policy`** (for example, `now/table` with `apply_all_tables=false`), its own rate-limit rules, and standard table/field ACLs (`sys_security_acl`).

---

## 2. Closing `glide.parameter.dump.table_denylist` Blind Spots Safely

This section applies across **all ServiceNow detection operations** (`T1213`, `T1552`, and future ServiceNow techniques). On stock ServiceNow Brazil, `sys_properties` record **`glide.parameter.dump.table_denylist`** lists **155 tables** whose entire URL query strings and Classic UI form-POST parameters are stripped from `syslog_transaction.url` (and suppression **inherits down table hierarchies**, e.g., `discovery_credentials` strips `api_key_credentials`).

Auditing all 155 default tables on Brazil shows that **~144 tables** are HR, Employee Relations, Lifecycle Events, Content Delivery, Campaigns, Chat/Virtual Agent, Assessments, and document drafts (`sn_hr_core_*`, `sn_hr_er_*`, `sn_hr_ef_*`, `sn_hr_le_*`, `sn_cd_*`, `sn_ca_*`, `asmt_*`, `live_message`, `sys_cs_*`), which **should remain in the denylist**. The remaining **11 high-value security tables** should be selectively removed from `glide.parameter.dump.table_denylist` **only when paired with log-pipeline scrubbing / keyed hashing** so structural forensic context and security hunting keywords are visible without storing raw PII or credentials in SIEM logs.

### A. Exact Tables to Remove from `glide.parameter.dump.table_denylist` & Pipeline Scrubbing Matrix

| Tables to Remove from `glide.parameter.dump.table_denylist` | Defensive Visibility Gained in `syslog_transaction.url` | Keep in Plaintext (Structural + Security Signals) | Scrub or Keyed-Hash (`HMAC-SHA256`) at Log-Processing Layer |
| --- | --- | --- | --- |
| **`sys_attachment`**, **`sys_attachment_doc`**, **`sys_attachment_doc_v2`** | Attachment filename hunting (`file_nameENDSWITH.pem`, `.key`, `.pfx`, `.env`, `LIKEpassword`), target `sys_attachment=<sys_id>` on raw chunk downloads, and `sysparm_limit` pagination | Table name, `sysparm_fields`, `sysparm_limit`, `sysparm_offset`, 32-hex `sys_id` values, column names (`file_name`, `table_name`, `position`), operators (`ENDSWITH`, `LIKE`, `=`), file extensions (`.pem`, `.key`, `.pfx`, `.p12`, `.env`, `.kdbx`, `.csv`, `.zip`), and allowlisted hunting keywords (`password`, `secret`, `token`, `credential`, `private`) | Arbitrary free-text filename literals outside the security-keyword/extension allowlist (replace with `hmac:<12hex>`); any Classic UI form-POST `data` / `file_name` values carrying customer names or PII |
| **`kb_knowledge`**, **`kb_knowledge_base`** | Bulk KB export flags (`?CSV`, `?JSONv2`, `?XML`), `sysparm_record_count`, `123TEXTQUERY321` / `LIKE` secret-hunting terms, and `sysparm_fields` | Export flags, `sysparm_fields`, `sysparm_limit`, `sysparm_record_count`, `sys_id`, `KB\d+` numbers, column names, operators (`123TEXTQUERY321`, `LIKE`), and allowlisted security-hunting keywords | Classic UI form-POST article body fields (`text`, `short_description`, `meta`); arbitrary non-allowlisted search strings (keyed-hash) |
| **`discovery_credentials`** *(also restores child tables including `api_key_credentials`, `basic_auth_credentials`, `ssh_private_key_credentials`)*, **`sys_connection`** | Credential-table query predicates (`name`, `type`, `active`), `sysparm_fields` (detecting requests for `password`, `client_secret`, `ssh_private_key`, `api_key`), and pagination | Table name, `sysparm_fields`, `sysparm_limit`, `sys_id`, `sys_class_name`, `type`, `active`, column names, operators | **Always drop/mask** Classic UI form-POST secret fields (`password`, `ssh_private_key`, `ssh_passphrase`, `api_key`, `secret_key`, `token`, `passphrase`, `user_name`) and any value matching high-entropy secret patterns (`>=16` chars mixed-class, `AKIA[0-9A-Z]{16}`, `-----BEGIN`, `eyJ[A-Za-z0-9_-]+\.`) |
| **`sys_journal_field`**, **`sys_email`** | Work-note and email-body secret sweeps (`valueLIKEpassword`, `bodyLIKEtoken`, `element=work_notes`) | Table name, `element`, `name`, `sysparm_fields`, `sysparm_limit`, `sys_id`, operators, and allowlisted security-hunting keywords (`password`, `secret`, `token`, `bearer`, `apikey`, `akia`, `private key`) | **Always drop/mask** Classic UI form-POST `value`, `body`, `body_text`, `recipients`, `copied`; email addresses (`[A-Za-z0-9._%+-]+@...`), phone numbers, SSNs, and non-allowlisted `LIKE` literals (replace with `hmac:<12hex>`) |
| **`sys_user`** | User-directory scraping (`sysparm_limit`, `sysparm_fields` requesting `email`, `user_name`, `roles`), account enumeration, and `?CSV`/`?JSONv2` directory exports | Table name, `sysparm_fields`, `sysparm_limit`, `sysparm_offset`, `sys_id`, `active`, `locked_out`, export flags | **Always scrub/hash** PII query values and form-POST fields (`email`, `first_name`, `last_name`, `phone`, `mobile_phone`, `home_phone`, `street`, `employee_number`, `user_password`) using keyed `HMAC-SHA256` so repeated lookups against the same user remain correlatable without storing plaintext PII |
| **`sys_audit`** *(optional: `sys_history_line`, `sys_history_set`)* | Reconnaissance against historical field values (e.g., hunting old passwords in `oldvalueLIKE...` or checking whether an attacker is inspecting audit coverage) | Table name, `tablename`, `fieldname`, `documentkey`, `sysparm_fields`, `sysparm_limit`, operators, allowlisted security keywords | **Always scrub/hash** `oldvalue` / `newvalue` literals outside the security-keyword allowlist and any PII/high-entropy strings |

> **Keep IN `glide.parameter.dump.table_denylist` (~144 tables)**: Leave all `sn_hr_core_*`, `sn_hr_er_*`, `sn_hr_ef_*`, `sn_hr_le_*`, `sn_hr_integrations_*`, `sn_employee_profile`, `sn_cd_*`, `sn_ca_*`, `asmt_*`, `live_message`, `chat_queue_entry`, `sys_cs_conversation`, and `sys_cs_message` tables on the denylist.
> **Note on `glide.rest.debug`, `glide.graphql.debug`, and `glide.sp.debug`**: Enabling all three simultaneously on ServiceNow Brazil produced **zero** additional REST, Batch, GraphQL, Service Portal, or Attachment debug entries in database tables (`syslog`, `syslog_transaction`, `sysevent`) and does **not** bypass `glide.parameter.dump.table_denylist`. Verbose debug output goes exclusively to per-node JVM `localhost_log` files.

### B. Example Log-Processing Pipeline Transformation (Cribl / Vector / Logstash)

Apply a deterministic URL-query scrubber before indexing `syslog_transaction.url` into your SIEM:

1. **Always strip form-POST sensitive keys**: drop or replace values for `password`, `user_password`, `client_secret`, `api_key`, `ssh_private_key`, `ssh_passphrase`, `token`, `secret`, `value`, `body`, `text`, `sysparm_ck` (when submitted as POST form params rather than `sysparm_query`).
2. **Parse `sysparm_query` clause-by-clause** (split on `^`, `^OR`, `^NQ`): keep `<field><operator>` verbatim, keep `32-hex` `sys_id`s, booleans, integers, file extensions, and terms matching a **security-keyword allowlist** (`password|passwd|pwd|secret|token|apikey|api_key|bearer|authorization|private.?key|akia|credential|\\.pem|\\.key|\\.pfx|\\.p12|\\.env|\\.kdbx`), and replace **every other literal value** (especially emails, names, high-entropy strings, or arbitrary business search terms) with `hmac:<first_12_hex_of_HMAC_SHA256(pipeline_key, value)>`.

```text
# Raw syslog_transaction.url (after removing sys_email from denylist):
/api/now/table/sys_email?sysparm_query=bodyLIKEpassword^ORrecipientsLIKEjane.doe@corp.example&sysparm_fields=sys_id,subject&sysparm_limit=500

# Sanitized SIEM event (preserves detection signal, protects PII):
/api/now/table/sys_email?sysparm_query=bodyLIKEpassword^ORrecipientsLIKEhmac:9f4a21c8e0b3&sysparm_fields=sys_id,subject&sysparm_limit=500
```

### C. Detecting Failed Low-Privilege (`itil`) Probes Against Sensitive Tables
- **Critical `syslog_transaction` & `security_log_0.txt` caveat**: Empirically on Brazil, when an `itil` user sends a REST Table API query to a restricted table (`sys_script_include`, `sys_script`, `ecc_queue`, `discovery_credentials`, `sys_auth_profile_basic`) and receives `HTTP 403`, **`syslog_transaction.http_response_code` still records `200`**, and `syslog`, `sysevent`, AND per-node `security_log_0.txt` (`SECLOG`) record **zero** entries (`localhost_log` logs only `render_size: 0` alongside `LocalhostTransactionLogger`). Note that `security_log_0.txt` *does* emit `PPROCESS_ACCESS_DENIED` for processor-level blocks (e.g., unauthorized `/sys.scripts.do`), `LOGIN_SUCCESS`/`LOGIN_FAILURE`, and `BACKGROUND_SCRIPT_EXECUTION`, just not Table API read ACL denials.
- **Detection rule**: Covered by [`snow_table_api_acl_probe_restricted_tables.yml`](../sigma/T1552/snow_table_api_acl_probe_restricted_tables.yml) (`syslog_transaction` with `type=rest`, `output_length=0`, targeting restricted code, ECC, and credential tables).

### D. Closing the GraphQL Logging Gap (Telemetry Enablement Guidance)
- **Empirical finding**: Zero GraphQL query log tables exist in ServiceNow's database (`sys_db_object` contains only 6 GraphQL schema/resolver config tables), and `security_log_0.txt` logs zero GraphQL events. Inspecting `localhost_log` on Brazil via `/download_file.do?sysparm_parent=logs&sysparm_child=localhost_log.YYYY-MM-DD.txt` showed:
  - **Default (`glide.graphql.debug = false`)**: `localhost_log` logs `DebugLogger GraphQL API - GlideGraphQL : referer=... operation_name=... graphql_fields="..."`, which omits `GlideRecord_Query` table details when `graphql_fields` is empty.
  - **Debug enabled (`glide.graphql.debug = true`)**: Adds a `DebugLogger DEBUG:` AST trace to `localhost_log` (~165 MB/day uncompressed, ~97 MB `.gz` even on an idle PDI), exposing the query name, resolver/table (`GlideRecord_Query/incident`), and requested columns—**but ServiceNow still replaces the `queryConditions` predicate with `<scrubbed>`**:
    ```text
    DebugLogger DEBUG: GraphQL API - GlideGraphQL : Starting execution of GraphQL query:
     query AtomicDebugProbe { GlideRecord_Query { incident(queryConditions:<scrubbed>, pagination: ) { _results { sys_id { value } number { value } } } } }
    DebugLogger GraphQL API - GlideGraphQL : graphql_fields="GlideRecord_Query/incident" execution_time_ms=290 database_queries=14
    ```
- **Recommended telemetry enablement hierarchy**:
  1. **Primary (lowest cost, highest control)**: Restrict `/api/now/graphql` (`api_path = now/graphql`) via `sys_api_access_policy` and `sys_rate_limit_rules` and keep `glide.graphql.introspection_enabled = false` and `glide.graphql.glide_record_schema.introspection_enabled = false` so untrusted/interactive API keys cannot run arbitrary `GlideRecord_Query` searches.
  2. **Only path that captures full `queryConditions` predicates (`LIKEpassword`, etc.)**: Terminate TLS at an **external API gateway / reverse proxy** in front of `/api/now/graphql` (and `/api/now/v1/batch`) to parse and log GraphQL operation names, queried table resolvers, and unredacted filter predicates into your SIEM (paired with pipeline scrubbing for PII/secrets).
  3. **ServiceNow-native fallback (table & field visibility only)**: If an external gateway is unavailable and your tenant already licenses **ServiceNow Log Export Service (LES)** to stream `localhost_log` off-instance, enabling `glide.graphql.debug = true` recovers **which tables and fields** (`GlideRecord_Query/incident`, selected columns) were queried over GraphQL—while keeping in mind that filter keywords (`queryConditions`) remain `<scrubbed>` and CPU/log-volume impact must be validated in non-production first.

### E. Closing the System Scheduler Logging Gap (`TRR6AEB22.SNOW.C`)
- **Empirical gap**: On stock ServiceNow Brazil, both `sysauto_script` and direct `sys_trigger` bypass `sys_update_xml` and `sys_update_version`, REST `POST` transactions omit the JSON body (hiding the `script` field), and Run Once `sys_trigger` rows self-delete immediately upon completion (`HTTP 404`).
- **Custom Business Rule forwarding**: To retain creation and modification visibility for scheduled scripts without enabling `sys_audit` on high-churn `sys_trigger`, deploy a custom `before` or `after` insert/update Business Rule on `sys_trigger` and `sysauto_script` that forwards job metadata and the verbatim `script` body to an external, append-only / tamper-resistant log sink.
- **Caveat (defense-in-depth)**: An `admin` can deactivate the Business Rule directly or bypass it programmatically from another script using `setWorkflow(false)`. Pair this logging with strict write ACLs on `sys_trigger` / `sysauto_script` and minimized permanent `admin` membership.

---

## 3. Account Separation & Egress Pinning (Eliminate Bulk Capabilities on Human Accounts)

- **Separate interactive users from bulk/integration accounts**: Standard human accounts (`itil`, knowledge users) should never hold broad API or bulk-export roles (`soap_query`, `export_set_admin`, `report_admin`, or unrestricted Table API access).
- **Scope API keys per API and per user**: ServiceNow's `x-sn-apikey` policies (`sys_api_access_policy`) are scoped per API—bind each integration's key strictly to the specific API, HTTP methods (`GET` vs. write), and specific tables it actually requires (`apply_all_tables=false`).
- **Pin bulk/integration accounts to known source IPs**: Use **IP Address Access Control (`ip_access`)** and Adaptive Authentication policies so a stolen API key or hijacked browser cookie cannot be replayed from off-network attacker infrastructure.

---

## 4. Slow Down Bulk Exfiltration (Turning Prevention into Detection Signal)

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

## 5. Detecting and Preventing Hijacked Browser Session Cookies (`JSESSIONID`)

Because ServiceNow legacy endpoints (such as Direct SOAP `/{table}.do?SOAP`, URL export processors `/{table}_list.do`, and `/sys_attachment.do`) accept an authenticated browser `JSESSIONID` cookie directly, detecting cookie replay is high-value across techniques.

### A. Native `syslog_transaction` Session Correlation
- Empirically on Brazil, `syslog_transaction` records **`session`** (the Java `JSESSIONID` identifier) alongside `remote_ip`, `sys_created_by`, `url`, and `type`.
- **Group by `session`, not `sys_created_by`**: Users legitimately maintain multiple concurrent sessions across devices or VPNs, whereas a single `JSESSIONID` should stay bound to one client context. High-signal anomalies for a given `session` include:
  - Multiple distinct `remote_ip` addresses or ASNs/geographies used simultaneously or in rapid succession (impossible travel / dual-client replay).
  - Sudden transaction-type pivots within a browser session—for example, moving from `type=form` UI browsing directly to `type=soap`, `type=export`, `type=json`, or scripted `type=rest` sweeps.
  - `[?]` Sudden `user_agent` string shifts on the same `session` (verify whether `user_agent` is populated by default on your target release / Brazil PDI before alerting on it).
- Cross-reference initial login IP and session lifecycle via `sysevent` (`name=login`), `sys_user_login_history`, and active records in `sys_user_session`.

### B. TLS / Client Fingerprinting (`JA4` / `JA4H`) at an Edge Proxy or WAF
- ServiceNow does **not** natively record TLS client fingerprints (`JA3`/`JA4`) or HTTP header fingerprints (`JA4H`) in `syslog_transaction`.
- Placing a TLS-terminating WAF or reverse proxy (for example, Cloudflare, Akamai, AWS WAF, or Envoy) in front of the instance to log **`JA4`/`JA4H`** alongside a **keyed hash of `JSESSIONID`** (never plaintext session cookies) — or correlating proxy logs with `syslog_transaction` via timestamp, `remote_ip`, and `url` — immediately exposes cookie replay whenever a browser cookie is reused from `curl`, Python, PowerShell, or a different browser/OS, even if the attacker spoofs `User-Agent` or routes through a residential proxy.

### C. Preventive Controls
- Enable **Adaptive Authentication Session Validation Context (SVC)** to continuously re-evaluate IP/network context during an active session rather than only at initial login.
- Restrict privileged and admin accounts using **IP Address Access Control (`ip_access`)** so stolen cookies cannot be replayed from off-network infrastructure.
- Set **`enforce_for_interactive_session = true`** on REST and SOAP API Access Policies where browser sessions do not require direct API access.

---

## 6. Hardening Server-Side Script Execution Surfaces (`T1059.007` / `TRR6AEB22`)

Unlike read-only collection (`T1213`), server-side script authoring and ad-hoc execution in **production** ServiceNow instances should be rare, change-controlled, and tightly restricted:

1. **Treat delegated scripting roles as privileged code-execution roles**:
   - Audit and minimize membership in `action_designer` (`TRR6AEB22.SNOW.I`, executes Script Steps as **`system`**), `catalog_admin` and `user_criteria_admin` (`TRR6AEB22.SNOW.L`), `import_admin` and `import_transformer` (`TRR6AEB22.SNOW.K`), `sp_admin` (`TRR6AEB22.SNOW.H`), `web_service_admin` (`TRR6AEB22.SNOW.F`), and `ui_action_admin` (`TRR6AEB22.SNOW.G`).
   - Do not assign these roles to routine ITIL operators or non-production-restricted accounts in production; enforce MFA, IP pinning (`ip_access`), and JIT elevation where feasible.
2. **Enforce sub-prod authoring and Update Set / CI-CD promotion**:
   - Prohibit direct REST Table API writes (`POST`/`PUT`/`PATCH`) to script metadata tables (`sys_script`, `sys_script_include`, `sys_script_fix`, `sys_ws_definition`, `sys_ws_operation`, `sys_ui_action`, `sp_widget`, `sys_hub_action_type_definition`, `sysevent_script_action`, `sys_transform_map`, `user_criteria`, `sc_cat_item_producer`, `sys_filter_option_dynamic`) and scheduler tables (`sysauto_script`, `sys_trigger`) via table-scoped `sys_api_access_policy` rules.
   - Alert on out-of-band `sys_update_xml` script changes outside approved CI/CD service accounts or change windows (see [`snow_metadata_script_authoring_update_xml.yml`](../sigma/T1059.007/snow_metadata_script_authoring_update_xml.yml)).
3. **Restrict externally callable and unauthenticated script entry points**:
   - Regularly audit `sys_script_include` for `client_callable=true` (invocable over unlogged `/xmlhttp.do`, `TRR6AEB22.SNOW.E`) and `sandbox_callable=true` (invocable silently through inline `javascript:` queries, `TRR6AEB22.SNOW.M`).
   - Audit `sys_ws_operation` for `requires_authentication=false` (`TRR6AEB22.SNOW.F`) and `sp_widget` for `public=true` (`TRR6AEB22.SNOW.H`).
4. **Maintain Guarded Script Evaluator protections and monitor sandbox rejections**:
   - Keep `glide.script.use.sandbox = true` and `com.glide.script.sandbox.ks.watchdog.enabled = true` enabled so inline `javascript:` queries and Dynamic Filter Options remain confined to `rhino.sandbox` (`KittyScriptEvaluator`).
   - Ingest `sys_gs_incompatible_scripts` into your SIEM and alert on non-system `rhino.sandbox` rejections (see [`snow_sandbox_query_eval_rejection.yml`](../sigma/T1059.007/snow_sandbox_query_eval_rejection.yml)).
5. **Close blind spots on Fix Scripts, `/xmlhttp.do`, and System Scheduler**:
   - Ingest `sys_progress_worker` to detect Fix Script execution (`TRR6AEB22.SNOW.B`), `sys_flow_context` for Workflow Studio Action runs (`TRR6AEB22.SNOW.I`), `sys_import_set` / `sys_import_set_run` for Transform Maps (`TRR6AEB22.SNOW.K`), and `security_log_0.txt` via LES for `BACKGROUND_SCRIPT_EXECUTION` and `GLIDE_RECORD_ACCESS` (`TRR6AEB22.SNOW.A`, `F`, `J`).
   - Deploy the custom Business Rule external-forwarding control in Section 2E for `sys_trigger` and `sysauto_script` (`TRR6AEB22.SNOW.C`), and inspect `/xmlhttp.do` at an external reverse proxy / API gateway if GlideAjax invocation visibility is required.

---

## 7. Pair Hardening with Privacy-Preserving Telemetry

See [`INGESTION.md`](INGESTION.md) for the companion logging guidance: ingest `syslog_transaction`, `sys_update_xml`, `sys_update_version`, `sys_progress_worker`, `sys_flow_context`, `sys_import_set`, `sys_gs_incompatible_scripts`, `ts_query`, `sysevent`, `syslog`, `sys_script_execution_history`, `sys_audit`, `sys_rate_limit_violations`, and per-node `security_log_0.txt` (via LES), and prefer field-level PII/secret redaction or keyed hashing in your log pipeline over relying solely on ServiceNow's whole-table `glide.parameter.dump.table_denylist`.
