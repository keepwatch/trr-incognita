# Stage 2 Telemetry Analysis & Procedure Consolidation: TRR22BC53

- **Local ID**: `TRR22BC53`
- **External ID(s)**: `T1552` (Unsecured Credentials)
- **Target Environment**: ServiceNow Brazil release (default instance logging settings; `glide.parameter.dump.table_denylist` contains 155 tables; standard KMF configuration active)
- **Execution Dates**: `2026-12-13` (automated REST/Batch/GraphQL/ACL/Password2 suite) & `2026-12-16` (authenticated Global Search `P1` and Background Script `P7`)
- **Raw Telemetry Location**: `telemetry/` (local, gitignored — all values below are sanitized; synthetic dummy records were deleted immediately after verification)

---

## Candidate Execution Summary

| Candidate | Executed? | Actor(s) | Outcome | Observed Telemetry Sources | Key Sanitized Indicators | Merged Into |
| --- | --- | --- | --- | --- | --- | --- |
| `P1` (`textsearch.do` + `globalsearch/search`) | Yes | `admin` (session cookie + `X-UserToken`) | Success (`HTTP 200` on `/textsearch.do`, `/$sn_global_search_results.do`, and `/api/now/globalsearch/search` — 3 search groups, 28,055 B) | `syslog_transaction`, `ts_query` | `syslog_transaction`: `type=form` (`/textsearch.do?sysparm_search=password`, `/$sn_global_search_results.do?sysparm_search=password`) and `type=rest` (`/api/now/globalsearch/search?sysparm_search=password`); `ts_query`: `search_term="password"`, `user=<sys_user>` | `TRR22BC53.SNOW.A` |
| `P2a` (`123TEXTQUERY321`) | Yes | `itil` (`x-sn-apikey`) | Success (`incident`: `HTTP 200`, 3 rows; `kb_knowledge`: `HTTP 200`, 0 rows) | `syslog_transaction` (`ts_query=0`, `ts_query_kb=0`) | `type=rest`; `incident` preserved `?sysparm_fields=...&sysparm_query=123TEXTQUERY321=password&sysparm_limit=5`; `kb_knowledge` stripped query string (`/api/now/table/kb_knowledge`) | `TRR22BC53.SNOW.B` |
| `P2b` (Unstructured `LIKE`) | Yes | `itil` (`x-sn-apikey`) | Success (`incident`: `200`, 3 rows; `sys_journal_field`: `200`, 0 rows; `sys_email`: `200`, 0 rows) | `syslog_transaction` (`ts_query=0`) | `type=rest`; `incident` preserved `short_descriptionLIKEpassword^ORdescriptionLIKEpassword`; `sys_journal_field` and `sys_email` stripped query strings | `TRR22BC53.SNOW.B` |
| `P3` (Scripts & Properties) | Yes | `itil` & `admin` (`x-sn-apikey`) | `itil`: `403` on `sys_script_include`, `sys_script`, `sys_rest_message_fn`; `200` (0 rows) on `sys_properties`. `admin`: `200` on all 4 | `syslog_transaction` (`sysevent=0`, `syslog=0`) | `type=rest`; ALL 4 tables preserved full `sysparm_query` verbatim in `url`, **including on `itil` HTTP 403 denials (`output_length=0`)** | `TRR22BC53.SNOW.B` |
| `P4` (Credential, OAuth & Cert Stores + Synthetic `Password2`) | Yes | `itil` & `admin` (`x-sn-apikey`) | `itil`: `403` on `discovery_credentials`, `sys_auth_profile_basic`, `api_key_credentials`, `sys_connection`, and `oauth_entity.client_secret`; `200` (0 rows) on `oauth_credential`, `sys_certificate`; `200` (5 rows) on `oauth_entity` metadata (`sys_id,name`). `admin`: `200` on all 7 tables and **received synthetic `Password2` fields in cleartext** | `syslog_transaction` (`syslog=0`, `sys_audit=0` on reads) | `type=rest`; `discovery_credentials`, `api_key_credentials` (via table inheritance!), and `sys_connection` stripped query strings; `oauth_entity`, `oauth_credential`, `sys_auth_profile_basic`, `sys_certificate` preserved query strings. REST serialization decrypted `Password2` transparently to cleartext `value` (masking only `display_value` as `**********`) | `TRR22BC53.SNOW.C` |
| `P5` (`sys_attachment` Filename Hunt) | Yes | `itil` (`x-sn-apikey`) | Success (`HTTP 200`, 0 rows) | `syslog_transaction` (`sysevent=0`) | `type=rest`, `url=/api/now/table/sys_attachment` (all `.pem`/`.key`/`password` filter predicates stripped by `table_denylist`) | `TRR22BC53.SNOW.B` |
| `P6` (`ecc_queue` & `ecc_agent_property`) | Yes | `itil` & `admin` (`x-sn-apikey`) | `itil`: `403` on both. `admin`: `200` (0 rows) on both | `syslog_transaction` (`sysevent=0`) | `type=rest`; both tables preserved `payloadLIKEpassword` and `nameLIKEpassword^ORnameLIKEkey` verbatim in `url` (including on `itil` `403` with `output_length=0`) | `TRR22BC53.SNOW.B` |
| `P7` (`sys.scripts.do` Synthetic `Password2` / KMF Test) | Yes | `admin` (session cookie + `sysparm_ck`) | Script executed (`POST 200`), but **both decryption calls failed**: `rawVal` returned 122-byte ciphertext (`rawIsPlain=false`); `getDecryptedValue()` blocked by KMF (`false`); `GlideEncrypter` threw `SecurityException` (`false`) | `syslog_transaction`, `syslog`, `sys_script_execution_history`, `sys_audit` (synthetic write/delete), `sysevent` | `syslog` (`source=com.glide.ui.ServletErrorListener`, `level=2`): `Access Denied to cryptographic module 'global.com_glide_web_service_consumer_glideencrypter' ... KB1112530`; `syslog` (`ScriptBackgroundCheck`) + `syslog_transaction` (`type=other`) + `sys_script_execution_history` logged full script verbatim | `TRR22BC53.SNOW.D` |
| `P8` (Batch + GraphQL) | Yes | `itil` (`x-sn-apikey`) | Both succeeded (`Batch`: `HTTP 200`, `sub=200`; `GraphQL`: `HTTP 200`, 3 matching incidents, `errors=False`) | `syslog_transaction` (`ts_query=0`) | Batch: `type=batch_rest`, `url=/api/now/v1/batch?`, `output_length=792`; GraphQL: `type=rest`, `url=/api/now/graphql?`, `output_length=322`. Both concealed target table (`incident`) and `LIKEpassword` predicate | `TRR22BC53.SNOW.E` (Batch) & `TRR22BC53.SNOW.F` (GraphQL) |

---

## Candidate-to-Procedure Consolidation Decisions

8 Stage-1 candidates (`P1`–`P8`) consolidated into **6 canonical procedures (`TRR22BC53.SNOW.A`–`F`)**:

| Canonical Procedure | Title | Source Candidates | Consolidation Rationale (Essential Operations & Telemetry) |
| --- | --- | --- | --- |
| `TRR22BC53.SNOW.A` | Global Zing Full-Text Secret Search | `P1` | Distinct multi-table Zing Global Search surface (`/textsearch.do` -> `/$sn_global_search_results.do` -> `/api/now/globalsearch/search`) requiring browser session cookie + `X-UserToken`. Empirically the **only** procedure that populates `ts_query` (`search_term`, `user`) in addition to preserving `sysparm_search` in `syslog_transaction.url`. Note: `/text_search.do` (with underscore) is not the Zing search processor; it treats `text_search` as a form view and does not invoke Zing. |
| `TRR22BC53.SNOW.B` | REST Table API Cleartext Secret Search | `P2a`, `P2b`, `P3`, `P5`, `P6` | All five candidates invoke the identical REST Table API handler (`GET /api/now/table/<table>?sysparm_query=...`) to read unencrypted cleartext fields (`short_description`, `value`, `body`, `script`, `file_name`, `payload`). Empirically, `123TEXTQUERY321` (`P2a`) bypasses `ts_query` completely (`ts_query=0`) and emits identical `syslog_transaction` (`type=rest`) records to `LIKE`/`ENDSWITH` queries (`P2b`, `P3`, `P5`, `P6`). Query-parameter visibility in `syslog_transaction.url` is governed uniformly by `glide.parameter.dump.table_denylist` rather than operator or target class. |
| `TRR22BC53.SNOW.C` | REST Table API Credential Store Extraction | `P4` | Kept distinct from `B` because reading ServiceNow's dedicated credential stores (`discovery_credentials`, `api_key_credentials`, `sys_auth_profile_basic`, `oauth_entity`) traverses an **additional essential cryptographic operation**: the REST Table API serialization layer transparently decrypts `Password2` fields via KMF into cleartext `value` for authorized `admin` readers without triggering KMF caller denials or `syslog` errors (masking only `display_value` as `**********`). Also exhibits table-hierarchy denylist inheritance (`discovery_credentials` -> `api_key_credentials`) and field-level ACL protection (`oauth_entity.client_secret`). |
| `TRR22BC53.SNOW.D` | Server-Side Script Secret Sweep and Explicit `Password2` Decryption | `P7` | Distinct server-side JavaScript execution engine (`POST /sys.scripts.do`) using `GlideRecord` directly. Bypasses REST Table API serialization (so `gr.getValue('password')` returns KMF ciphertext rather than plaintext), triggers KMF Module Access Policy enforcement (`Access Denied to cryptographic module ... KB1112530` in `syslog` level 2) on `getDecryptedValue()`, throws `java.lang.SecurityException` (`KB1320986`) on deprecated `GlideEncrypter`, and records verbatim script source across `syslog` (`ScriptBackgroundCheck`), `syslog_transaction` (`type=other`), and `sys_script_execution_history`. |
| `TRR22BC53.SNOW.E` | REST Batch API Opaque-Envelope Secret Search | `P8` (Batch) | Distinct Batch REST envelope handler (`POST /api/now/v1/batch`, policy `now/batch`, `syslog_transaction.type=batch_rest`). Dispatches nested REST sub-requests inside an unlogged JSON POST body, concealing both target table and secret-search predicates even against **non-denylisted** tables (`incident`, `sys_properties`, `sys_script_include`, `ecc_queue`). |
| `TRR22BC53.SNOW.F` | GraphQL API Opaque-Envelope Secret Search | `P8` (GraphQL) | Distinct GraphQL schema/resolver handler (`POST /api/now/graphql`, policy `now/graphql`, `syslog_transaction.type=rest`). Executes `GlideRecord_Query` with `queryConditions` inside an unlogged JSON POST body, concealing both target table and secret-search predicates even against **non-denylisted** tables while bypassing `ts_query`. Split from `E` because Batch and GraphQL use independent backend handlers, access policies, and `syslog_transaction.type` classifications (consistent with `TRR013EE1`). |

---

## Empirical Answers to Stage 1 `[?]` Questions

1. **Q1 (`P1` vs. `P2` `ts_query` visibility)**:
   - **Observed**: Authenticated Global Search hits `GET /textsearch.do?sysparm_search=password` (redirects to `/$sn_global_search_results.do?sysparm_search=password`, both `type=form` in `syslog_transaction`), which triggers `GET /api/now/globalsearch/search?sysparm_search=password` (`type=rest`, Cookie + `X-UserToken`). That Global Search API call writes a row to **`ts_query`** (`search_term="password"`, `user=<sys_user>`) and preserves `sysparm_search=password` in `syslog_transaction.url`. By contrast, Table API `123TEXTQUERY321=password` (`P2a`) matched 3 `incident` records while writing **0 rows to `ts_query` and `ts_query_kb`**.
2. **Q2 (ACL exposure for low-privilege `itil` vs. `admin`)**:
   - **Observed**:
     - `itil` allowed (`HTTP 200` with records): `incident` (3), `oauth_entity` metadata-only (`sys_id,name`, 5 rows — **but `HTTP 403` when requesting `client_secret` on a synthetic client record**).
     - `itil` allowed (`HTTP 200`, 0 rows due to row-level ACLs or empty table): `kb_knowledge`, `sys_journal_field`, `sys_email`, `sys_attachment`, `sys_properties`, `oauth_credential`, `sys_certificate`.
     - `itil` denied (`HTTP 403`, `output_length=0` in `syslog_transaction`): `sys_script_include`, `sys_script`, `sys_rest_message_fn`, `discovery_credentials`, `sys_auth_profile_basic`, `api_key_credentials`, `sys_connection`, `ecc_queue`, `ecc_agent_property`.
     - `admin` allowed (`HTTP 200`): all 18 tested tables.
3. **Q3 (`glide.parameter.dump.table_denylist` coverage across secret tables)**:
   - **Observed**: On Brazil, `glide.parameter.dump.table_denylist` lists 155 tables.
     - **Query strings stripped from `syslog_transaction.url` (7 of 18)**: `kb_knowledge`, `sys_journal_field`, `sys_email`, `sys_attachment`, `discovery_credentials`, `sys_connection`, **plus `api_key_credentials`** via table inheritance from `discovery_credentials` despite not appearing verbatim in the property string.
     - **Query strings preserved verbatim in `syslog_transaction.url` (11 of 18)**: `incident`, `sys_script_include`, `sys_script`, `sys_properties`, `sys_rest_message_fn`, `oauth_entity`, `oauth_credential`, `sys_auth_profile_basic`, `sys_certificate`, `ecc_queue`, `ecc_agent_property` — including on `HTTP 403` denied requests (`output_length=0`).
4. **Q4 (`Password2` field responses over REST Table API `P4`)**:
   - **Observed**: Against temporary synthetic records in `sys_auth_profile_basic` (`password: password2`), `basic_auth_credentials`/`discovery_credentials` (`password: password2`), and `oauth_entity` (`client_secret: password2`), REST Table API `GET` as `admin` (default `sysparm_display_value=false`) returned the synthetic secret **in cleartext** across all three tables. With `sysparm_display_value=all`, `display_value` was masked as `**********` while `value` **still returned cleartext**. Separately, `discovery_credentials.ssh_private_key`, `oauth_credential.token`, and `sys_certificate.pem_certificate` are typed as plain `string` in `sys_dictionary`.
5. **Q5 (KMF decryption behavior in Background Scripts `P7`)**:
   - **Observed**: Inside `POST /sys.scripts.do` (as `admin`, global scope) against a synthetic `sys_auth_profile_basic` record:
     - `r.getValue('password')` returned 122 bytes of KMF ciphertext (`rawIsPlain=false`).
     - `r.password.getDecryptedValue()` was **denied by KMF** (`false`) and emitted a `syslog` `level=2` (Error) record from `source="com.glide.ui.ServletErrorListener"`: `"Access Denied to cryptographic module 'global.com_glide_web_service_consumer_glideencrypter' ... KB1112530 : no thrown error"`.
     - `new GlideEncrypter().decrypt(rawVal)` threw `java.lang.SecurityException: Unsupported call to GlideEncrypter. Details: GlideEncrypter is deprecated and now returns null, please refer KB1320986 for alternatives; Reason: TripleDES deprecation; Category: Security`.
     - No row was created in `sys_kmf_crypto_caller_policy` (`result` table remained empty); `sys_audit` and `sysevent` (`module.key.registry`) recorded key initialization/deletion of the synthetic record only.
6. **Q6 (GraphQL `queryConditions` secret search `P8`)**:
   - **Observed**: `POST /api/now/graphql` with `GlideRecord_Query { incident(queryConditions: "short_descriptionLIKEpassword", pagination: { limit: 5, offset: 0 }) { _results { sys_id { value } number { value } } } }` succeeded (`HTTP 200`, 3 rows, `errors=False`) as standard `itil`. `syslog_transaction` logged only `type=rest, out=322, url=/api/now/graphql?` and `ts_query=0` — concealing both the target table and the search predicate on a non-denylisted table.

---

## Confirmed Blind Spots & Default-Logging Caveats

- **`ts_query` coverage is narrow**: Only `/api/now/globalsearch/search` (`TRR22BC53.SNOW.A`) populates `ts_query`. Table API `123TEXTQUERY321`, Table API `LIKE`/`ENDSWITH`, Batch API, GraphQL, and Background Scripts all leave zero entries in `ts_query`.
- **Denylist strips secret-hunting predicates on high-value unstructured & credential tables**: `kb_knowledge`, `sys_journal_field`, `sys_email`, `sys_attachment`, `discovery_credentials`, `api_key_credentials`, and `sys_connection` log only the base path (`/api/now/table/<table>`) in `syslog_transaction.url`.
- **REST `Password2` decryption emits no cryptographic audit trail**: Reading `Password2` fields over REST Table API (`TRR22BC53.SNOW.C`) as `admin` returns cleartext values without writing any KMF error, `syslog` entry, `sysevent`, or `sys_audit` read record.
- **Batch and GraphQL hide predicates even on non-denylisted tables**: Wrapping queries against `incident`, `sys_properties`, `sys_script_include`, or `ecc_queue` inside `/api/now/v1/batch` (`TRR22BC53.SNOW.E`) or `/api/now/graphql` (`TRR22BC53.SNOW.F`) removes both table name and search keywords from `syslog_transaction.url` under default logging.
- **`syslog_transaction.http_response_code` still records `200` on Table API `HTTP 403` ACL denials**: Live verification against `sys_script_include` (`HTTP 403`) and `discovery_credentials` (`HTTP 403`) as `t1213_user` (`itil`) confirmed `syslog_transaction.http_response_code = "200"`, `syslog = 0`, and `sysevent = 0`. The **only** database-level indicator that the ACL rejected the request is **`output_length = "0"`** (compared to `output_length = "13"` for `{"result":[]}` on an empty `HTTP 200` row-filtered response such as `sys_properties`).
- **Zero GraphQL query log tables exist in the database, and `glide.graphql.debug=true` still scrubs `queryConditions` in `localhost_log`**: Querying `sys_db_object` for `*graphql*` returned only 6 configuration/schema tables (`sys_graphql_schema`, `sys_graphql_resolver`, `sys_graphql_resolver_mapping`, `sys_graphql_typeresolver`, `sys_ux_data_broker_graphql`, `sys_rw_amb_graphql_action`). Downloading and inspecting the active per-node files via `/download_file.do` (`v_logfiles`) proved:
  - With **`glide.graphql.debug = false`** (default), `localhost_log` writes `LocalhostTransactionLogger` (`/api/now/graphql`, `type: rest`, `user`) and `DebugLogger GraphQL API - GlideGraphQL : referer=... operation_name=... graphql_fields="..."`, omitting target table names for `GlideRecord_Query` when `graphql_fields` is empty.
  - With **`glide.graphql.debug = true`**, `localhost_log` adds `DebugLogger DEBUG: GraphQL API - GlideGraphQL : Starting execution of GraphQL query:` showing the query name, resolver/table (`GlideRecord_Query/incident`), and requested fields, **but ServiceNow scrubs the `queryConditions` value as `<scrubbed>`** (`incident(queryConditions:<scrubbed>, pagination: )`) and omits `sys_id`/`syslog` database output. Meanwhile, `localhost_log` grows ~165 MB/day uncompressed (~97 MB `.gz`) even on an idle instance.
- **`security_log_0.txt` (`SECLOG`) also omits REST Table API `HTTP 403` ACL denials and GraphQL queries**: Inspecting all 24,315 lines of `security_log_0.txt` confirmed it logs `HTTP_OUTBOUND_REQUEST`, `GLIDE_RECORD_ACCESS`, `PASSWORD_RESET`, `LOGIN_SUCCESS`, `LOGIN_FAILURE`, `BACKGROUND_SCRIPT_EXECUTION`, `VALIDATED_PAYLOAD_EXECUTION`, `USER_CREATED`, and `PPROCESS_ACCESS_DENIED` (e.g., unauthorized `/sys.scripts.do`), but logged **zero events** for `t1213_user` REST `HTTP 403` Table API ACL denials (`sys_script_include`, `discovery_credentials`) or GraphQL executions (`localhost_log` recorded only `render_size: 0`).
- **Platform-wide denylist & defensive guidance**: Full 155-table `glide.parameter.dump.table_denylist` breakdown, exact 11-table selective removal + pipeline scrubbing/HMAC-SHA256 specification, Batch/GraphQL restriction controls, and telemetry enablement recommendations live at the platform level in [`docs/platforms/servicenow.md`](../../../../docs/platforms/servicenow.md), [`controls/servicenow/DEFENSIVE_RECOMMENDATIONS.md`](../../../../controls/servicenow/DEFENSIVE_RECOMMENDATIONS.md), and [`controls/servicenow/INGESTION.md`](../../../../controls/servicenow/INGESTION.md).

---

## Sanitized Field Observations (for DDMs)

### `TRR22BC53.SNOW.A` (Global Zing Search)
```json
{
  "syslog_transaction_form": {
    "sys_created_by": "t1213_admin",
    "type": "form",
    "url": "/textsearch.do?sysparm_search=password",
    "output_length": "52"
  },
  "syslog_transaction_api": {
    "sys_created_by": "t1213_admin",
    "type": "rest",
    "url": "/api/now/globalsearch/search?sysparm_search=password",
    "output_length": "28055"
  },
  "ts_query": {
    "sys_created_by": "t1213_admin",
    "search_term": "password"
  }
}
```

### `TRR22BC53.SNOW.B` (REST Table API Cleartext Search)
```json
{
  "syslog_transaction_non_denylisted": {
    "sys_created_by": "t1213_user",
    "type": "rest",
    "url": "/api/now/table/incident?sysparm_fields=sys_id,number&sysparm_query=123TEXTQUERY321=password&sysparm_limit=5",
    "output_length": "216"
  },
  "syslog_transaction_denied_non_denylisted": {
    "sys_created_by": "t1213_user",
    "type": "rest",
    "url": "/api/now/table/sys_script_include?sysparm_fields=sys_id,name&sysparm_query=scriptLIKEtoken&sysparm_limit=5",
    "output_length": "0"
  },
  "syslog_transaction_denylisted": {
    "sys_created_by": "t1213_user",
    "type": "rest",
    "url": "/api/now/table/sys_attachment",
    "output_length": "13"
  }
}
```

### `TRR22BC53.SNOW.C` (REST Credential Store Extraction with Transparent `Password2` Decryption)
```json
{
  "syslog_transaction_denylisted_inherited": {
    "sys_created_by": "t1213_admin",
    "type": "rest",
    "url": "/api/now/table/discovery_credentials",
    "output_length": "360"
  },
  "syslog_transaction_non_denylisted": {
    "sys_created_by": "t1213_admin",
    "type": "rest",
    "url": "/api/now/table/sys_auth_profile_basic?sysparm_fields=sys_id,name,username,password&sysparm_query=sys_id=<redacted>&sysparm_limit=1",
    "output_length": "170"
  }
}
```

### `TRR22BC53.SNOW.D` (Background Script Secret Sweep & Explicit `Password2` Decryption)
```json
{
  "syslog_transaction": {
    "sys_created_by": "t1213_admin",
    "type": "other",
    "url": "/sys.scripts.do?runscript=Run script&sysparm_ck=<redacted>&sys_scope=global&script=<verbatim_script>",
    "output_length": "8115"
  },
  "syslog_bg": {
    "source": "ScriptBackgroundCheck",
    "level": "0",
    "message": "Background Script run by: t1213_admin on app000000.dc000.service-now.com:dev00000001\n<verbatim_script>"
  },
  "syslog_kmf_denied": {
    "source": "com.glide.ui.ServletErrorListener",
    "level": "2",
    "message": "Access Denied to cryptographic module 'global.com_glide_web_service_consumer_glideencrypter' ... KB1112530 : no thrown error"
  },
  "sys_script_execution_history": {
    "executed_by": "<sys_user_sys_id>",
    "script": "<verbatim_script>"
  }
}
```

### `TRR22BC53.SNOW.E` (Batch API Opaque Secret Search)
```json
{
  "syslog_transaction": {
    "sys_created_by": "t1213_user",
    "type": "batch_rest",
    "url": "/api/now/v1/batch?",
    "output_length": "792"
  }
}
```

### `TRR22BC53.SNOW.F` (GraphQL API Opaque Secret Search)
```json
{
  "syslog_transaction": {
    "sys_created_by": "t1213_user",
    "type": "rest",
    "url": "/api/now/graphql?",
    "output_length": "322"
  }
}
```
