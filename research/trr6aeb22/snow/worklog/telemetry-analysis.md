# Stage 2 Telemetry Analysis & Procedure Consolidation: TRR6AEB22

- **Local ID**: `TRR6AEB22`
- **External ID**: `T1059.007` (Command and Scripting Interpreter: JavaScript)
- **Target Environment**: ServiceNow Brazil release (`glide-brazil-08-25-2026__patch2m-11-05-2026`), default instance logging configuration (`com.glide.hub.flow_engine.log_level=WARN`, `glide.security.sandbox_no_logging=true`, `glide.script.use.sandbox=true`, `com.glide.script.sandbox.ks.watchdog.enabled=true`)
- **Execution Date**: `2026-12-24` (UTC)
- **Test Accounts**:
  - `t1213_admin`: `admin` account (without `security_admin`; REST API Key `x-sn-apikey` and authenticated UI session cookie)
  - `t1213_user`: low-privilege test user holding `itil`, `report_user`, `soap_query` (REST API Key `x-sn-apikey`)
- **Raw Telemetry Location**: `research/trr6aeb22/snow/telemetry/` (local, gitignored — all values below are sanitized)

---

## 1. Candidate Execution Summary

| Candidate | Surface Tested | Auth Mode | Outcome | Observed Telemetry Sources | Key Sanitized Indicators | Merged Into |
| --- | --- | --- | --- | --- | --- | --- |
| `P1` | `POST /sys.scripts.do` | UI session cookie (`t1213_admin`, plain `admin`) | Executed (`HTTP 200`) | `syslog_transaction` (2), `syslog` (2), `sys_script_execution_history` (1), `security_log_0.txt` (1); `sys_update_xml=0`, `sys_update_version=0`, `sys_audit=0` | `syslog`: `source="ScriptBackgroundCheck"` (verbatim script); `syslog_transaction`: `type="other"`, `url="/sys.scripts.do?...&script=..."`; `sys_script_execution_history`: `executed_by`, `script`, `result`; `SECLOG`: `event="BACKGROUND_SCRIPT_EXECUTION"` | `TRR6AEB22.SNOW.A` |
| `P2` | `sys_script_fix` FG & BG via `POST /xmlhttp.do` (`com.snc.apps.ScriptFixXMLHttpProcessor`) | `x-sn-apikey` (CRUD) + UI cookie + `X-UserToken` (run) | Executed (FG & BG, `HTTP 200`) | **`sys_progress_worker` (2)**, `sys_update_xml` (1), `sys_update_version` (2), `sys_audit` (1, `DELETED` only); **`syslog_transaction=0` for `/xmlhttp.do`**, `sys_script_execution_history=0`, `sys_execution_tracker=0`, `SECLOG=0` | `sys_progress_worker`: `name="Fix Script: ATOMIC_T1059_007_P2_FIX"`, `state="complete"`, `state_code="success"`, `message="*** Script: ..."` | `TRR6AEB22.SNOW.B` |
| `P3a` | `sysauto_script` (`run_type=once`) | `x-sn-apikey` (`t1213_admin`) | Executed as `t1213_admin` | `syslog_transaction` (REST CRUD only), `sys_audit` (1, `DELETED` only); **`sys_update_xml=0`**, **`sys_update_version=0`**, `syslog_transaction(scheduler)=0`, `SECLOG=0` | `syslog` only recorded explicit `gs.info()` (`sys_created_by="t1213_admin"`); no scheduler transaction or update-set record | `TRR6AEB22.SNOW.C` |
| `P3b` | Direct `sys_trigger` (`trigger_type=0`) | `x-sn-apikey` (`t1213_admin`) | Executed as **`system`** & self-deleted (`404` post-run) | `syslog_transaction` (REST `POST /api/now/table/sys_trigger?` only); **`sys_update_xml=0`**, **`sys_update_version=0`**, **`sys_audit=0`**, `syslog_transaction(scheduler)=0`, `SECLOG=0` | Explicit `gs.info()` ran as `sys_created_by="system"`; record vanished immediately after completion leaving zero DB copy of script body | `TRR6AEB22.SNOW.C` |
| `P4` | `sys_script` (`before query` Business Rule on `incident`) | `x-sn-apikey` (`t1213_admin` CRUD; `t1213_user` trigger) | Executed as `t1213_user` | `sys_update_xml` (1, payload retained), `sys_update_version` (2, payload retained), `sys_audit` (`DELETED` only), `syslog_transaction` (CRUD + trigger `GET /api/now/table/incident`); `SECLOG=0` | `sys_update_xml`: `type="Business Rule"`, verbatim script in XML `payload`; triggering table query carries no Business Rule indicator | `TRR6AEB22.SNOW.D` |
| `P5` | `sys_script_include` (`client_callable=true`) + `GET /xmlhttp.do` | `x-sn-apikey` (CRUD) + UI cookie + `X-UserToken` (invoke) | Executed (`HTTP 200`, XML answer returned) | `sys_update_xml` (1), `sys_update_version` (2), `sys_audit` (`DELETED` only); **`syslog_transaction=0` for `/xmlhttp.do`!** `SECLOG` only logs `oauth_entity` update cascade on delete | `/xmlhttp.do` invocation leaves zero `syslog_transaction` entries; `sys_update_xml`/`sys_update_version` record `type="Script Include"` | `TRR6AEB22.SNOW.E` |
| `P6a` | `sys_ws_definition` + `sys_ws_operation` (`GET /api/<ns>/.../ping`) | `x-sn-apikey` (CRUD) + UI cookie + `X-UserToken` (invoke) | Executed (`HTTP 200`, JSON returned) | `syslog_transaction` (`type="rest"`, custom route), `sys_update_xml` (2), `sys_update_version` (4), `sys_audit` (`DELETED` only), **`SECLOG`: `GLIDE_RECORD_ACCESS` on `sys_ws_definition` insert** | `syslog_transaction`: `url="/api/<ns>/atomic_t1059_007_p6a/ping?"`; `SECLOG`: `table="sys_ws_definition"`, `db_operation="insert"`, `watched_field_values="base_uri EQ ..."` | `TRR6AEB22.SNOW.F` |
| `P6b` | `sys_processor` (legacy scripted processor) | `x-sn-apikey` (`t1213_admin`) | **Blocked (`HTTP 403`)** even as `admin` | `syslog_transaction` (`type="rest"`, `http_response_code="200"`, `output_length="0"`), `syslog` (`ServletErrorListener` `Operation Failed`) | Legacy `sys_processor` creation is restricted/deprecated on stock Brazil; documented as platform restriction under `F` | Noted under `TRR6AEB22.SNOW.F` |
| `P7` | `sys_ui_action` (`client=false`) via `POST /incident.do` | `x-sn-apikey` (CRUD) + UI cookie + `X-UserToken` (form POST) | Executed (`HTTP 302` -> `200`) | `syslog_transaction` (`type="form"`, `code="302"`), `sys_update_xml` (1), `sys_update_version` (2), `sys_audit` (`DELETED` only); `SECLOG=0` | `syslog_transaction`: `url="/incident.do?sys_action_id=<id>&...&sys_action=atomic_t1059_007_p7..."` (preserved on non-denylisted table) | `TRR6AEB22.SNOW.G` |
| `P8` | `sp_widget` via `POST /api/now/sp/widget/{id}?portal_id=...` | `x-sn-apikey` (CRUD) + UI cookie + `X-UserToken` (invoke) | Executed (`HTTP 201`, JSON `data.marker` returned; `x-sn-apikey` returned empty `{}`) | `syslog_transaction` (`type="rest"`, `url` preserves `portal_id`), `sys_update_xml` (1), `sys_update_version` (2), `sys_audit` (`DELETED`), `sys_audit_delete` (1); `SECLOG=0` | `syslog_transaction`: `url="/api/now/sp/widget/{sys_id}?portal_id={portal_id}"`; `sys_update_xml`: `type="Widget"` | `TRR6AEB22.SNOW.H` |
| `P9` | Workflow Studio custom Action Script Step (`sys_hub_action_type_definition`) | Interactive UI (`t1213_admin`, Save + Test) | Executed as **`system`** | **`sys_flow_context` (1)**, `syslog_transaction` (`/api/now/processflow/action/action_types/{id}/test`), `sys_update_xml` (1, script in XML payload), `sys_update_version` (2); `sys_flow_log=0`, `sys_audit=0`, `SECLOG=0` | `sys_flow_context`: `name="ATOMIC_T1059_007_P9_ACTION"`, `state="COMPLETE"`, `sys_created_by="t1213_admin"`; script executed as `system` | `TRR6AEB22.SNOW.I` |
| `P10` | `sysevent_register` + `sysevent_script_action` triggered via `sysevent` | `x-sn-apikey` (`t1213_admin`) | Executed as **`system`** (`state="processed"`) | `sysevent` (`state="processed"`), `sys_update_xml` (2), `sys_update_version` (4), `sys_audit` (`DELETED` only), **`SECLOG`: `GLIDE_RECORD_ACCESS` on `sysevent_script_action` insert**; `syslog_transaction(scheduler)=0` | `SECLOG`: `table="sysevent_script_action"`, `db_operation="insert"`, `watched_field_values="name EQ ... event_name EQ ..."`; handler ran as `system` | `TRR6AEB22.SNOW.J` |
| `P11` | `sys_transform_map` (`run_script=true`) via `POST /api/now/import/imp_notification` | `x-sn-apikey` (CRUD) + UI cookie + `X-UserToken` (import) | Executed (`HTTP 201`, `Ignored by script`) | **`sys_import_set`**, **`sys_import_set_run`**, `syslog_transaction` (`type="rest"`, `/api/now/import/imp_notification?`), `sys_update_xml` (1), `sys_update_version` (2), `sys_audit` (`DELETED` only); `SECLOG=0` | `sys_import_set` (`mode="synchronous"`, `table_name="imp_notification"`) & `sys_import_set_run`; `sys_update_xml`: `type="Table Transform Map"` | `TRR6AEB22.SNOW.K` |
| `P12a` | `user_criteria` (`advanced=true`) attached via `sc_cat_item_user_criteria_mtom` | `x-sn-apikey` (`t1213_admin` CRUD; `t1213_user` Catalog GET) | Executed as `t1213_user` | `sys_update_xml` (2), `sys_update_version` (4), `sys_audit` (`DELETED` only), `syslog_transaction` (`GET /api/sn_sc/servicecatalog/items/{id}?`); `SECLOG=0` | `sys_update_xml`: `type="User Criteria"`; script evaluated implicitly during low-privilege catalog item fetch | `TRR6AEB22.SNOW.L` |
| `P12b` | `sc_cat_item_producer` via `POST /api/sn_sc/servicecatalog/items/{id}/submit_producer` | `x-sn-apikey` (`t1213_admin`) | Executed (`HTTP 200`, `setAbortAction(true)` -> `sys_id="-1"`) | `sys_update_xml` (1), `sys_update_version` (3), `sys_audit` (`DELETED`), `sys_audit_delete` (1), `syslog_transaction` (`POST .../submit_producer?`); `SECLOG=0` | `sys_update_xml`: `type="Record Producer"`; `syslog_transaction`: `url="/api/sn_sc/servicecatalog/items/{id}/submit_producer?"` | `TRR6AEB22.SNOW.L` |
| `P13a` | Inline `javascript:` in `sysparm_query` (`incident`, `kb_knowledge`, `sys_user`) | `x-sn-apikey` (`t1213_user`, low-priv `itil`) | Valid expr executed (`gs.getUserName()` matched `t1213_user`); `var x=1;x;` blocked by `KittyScriptEvaluator` | Valid: `syslog_transaction` only (`url` kept on `incident`, **stripped on `kb_knowledge` / `sys_user`**). Blocked: **`sys_gs_incompatible_scripts` (1)** + `syslog` (`ServletErrorListener`, full stack & source) | `sys_gs_incompatible_scripts`: `normalized_script="var x=?;x;"`, `scope="rhino.sandbox"`, `pagetitle="api/now/table/incident"`, `sys_created_by="t1213_user"` | `TRR6AEB22.SNOW.M` |
| `P13b` | `sys_filter_option_dynamic` (`caller_idDYNAMIC{id}`) | `x-sn-apikey` (`t1213_admin` CRUD; `t1213_user` trigger) | Multi-stmt blocked; non-sandbox SI blocked; `sandbox_callable=true` SI **executed** (matched `INC0008001`) | Multi-stmt: **`sys_gs_incompatible_scripts`** + `syslog`. Non-sandbox SI: `syslog` (`Not allowing access to script include rhino.sandbox.*`). Valid `sandbox_callable=true` SI: **`syslog=0`** even when calling `gs.info()` (`glide.security.sandbox_no_logging=true`); `sys_update_xml`/`sys_update_version` on definition | Both `DYNAMIC{id}` and inline `javascript:new <SI>().fn()` traverse `KittyScriptEvaluator` (`rhino.sandbox`) and silence `gs.info()` | `TRR6AEB22.SNOW.M` |

---

## 2. Candidate-to-Procedure Consolidation Decisions

| Canonical Procedure | Title | Source Candidates | Consolidation Rationale (Essential Operations & Telemetry) |
| --- | --- | --- | --- |
| `TRR6AEB22.SNOW.A` | Ad-Hoc Background Script Execution | `P1` | Distinct unstored synchronous execution via `POST /sys.scripts.do`; sole procedure writing `sys_script_execution_history`, `syslog` (`ScriptBackgroundCheck`), verbatim `script` in `syslog_transaction.url`, and `SECLOG` `BACKGROUND_SCRIPT_EXECUTION`. |
| `TRR6AEB22.SNOW.B` | Stored Fix Script Execution | `P2` | Kept distinct from `A` and `E`: stores metadata in `sys_script_fix` (`sys_update_xml`/`sys_update_version`) and executes via `ScriptFixXMLHttpProcessor` (`/xmlhttp.do`, absent from `syslog_transaction`), uniquely writing **`sys_progress_worker`** while bypassing `sys_script_execution_history` and `ScriptBackgroundCheck`. |
| `TRR6AEB22.SNOW.C` | System Scheduler Script Execution | `P3a`, `P3b` | Merged `sysauto_script` and direct `sys_trigger` into one System Scheduler procedure: both execute asynchronously inside the scheduler worker with zero `sys_update_xml`, zero `sys_update_version`, and zero `syslog_transaction` (`scheduler`). Both entry variants (persisted `sysauto_script` vs. ephemeral self-deleting `sys_trigger` running as `system`) are documented explicitly. |
| `TRR6AEB22.SNOW.D` | Database-Triggered Business Rule Execution | `P4` | Kept distinct: hooks directly into the `GlideRecord` ORM pipeline (`sys_script`) and fires synchronously during ordinary table operations without emitting execution-specific telemetry. |
| `TRR6AEB22.SNOW.E` | Script Include and GlideAjax Invocation | `P5` | Kept distinct: exposes reusable `sys_script_include` (`AbstractAjaxProcessor`) methods over `/xmlhttp.do`, which leaves **zero `syslog_transaction` entries** on invocation while recording authoring in `sys_update_xml`/`sys_update_version`. |
| `TRR6AEB22.SNOW.F` | Scripted REST API Endpoint Execution | `P6a` *(+ `P6b` noted as blocked)* | Kept distinct: defines custom HTTP endpoints (`sys_ws_definition`/`sys_ws_operation`), logs inbound calls in `syslog_transaction` (`type="rest"`), and uniquely emits `SECLOG` `GLIDE_RECORD_ACCESS` on `sys_ws_definition` insert. Legacy `sys_processor` (`P6b`) returned `HTTP 403` even as `admin` on Brazil and is noted as blocked rather than a separate active procedure. |
| `TRR6AEB22.SNOW.G` | Server-Side UI Action Execution | `P7` | Kept distinct: triggers via Classic UI form submission (`POST /{table}.do`), uniquely recording `type="form"` with `sys_action` and `sys_action_id` in `syslog_transaction.url` (on non-denylisted tables). |
| `TRR6AEB22.SNOW.H` | Service Portal Widget Server Script Execution | `P8` | Kept distinct: delegated `sp_admin` boundary executing server scripts through Service Portal REST (`/api/now/sp/widget/{id}?portal_id=...`, `type="rest"`, query parameters preserved; supports `public=true` unauthenticated `guest` invocation). |
| `TRR6AEB22.SNOW.I` | Workflow Studio Script Step Execution | `P9` | Kept distinct: delegated `action_designer` role boundary executing in `system` context via the Flow Engine, uniquely emitting **`sys_flow_context`** and `/api/now/processflow/action/action_types/{id}/test` transactions. |
| `TRR6AEB22.SNOW.J` | Event-Driven Script Action Execution | `P10` | Kept distinct: decoupled asynchronous execution dispatched by the `sysevent` queue under `system` context; uniquely emits `SECLOG` `GLIDE_RECORD_ACCESS` on `sysevent_script_action` insert alongside processed `sysevent` records. |
| `TRR6AEB22.SNOW.K` | Import Set Transform Map Script Execution | `P11` | Kept distinct: delegated `import_admin`/`import_transformer` role boundary running server scripts during `/api/now/import/{staging_table}` transformation and uniquely writing **`sys_import_set`** and **`sys_import_set_run`**. |
| `TRR6AEB22.SNOW.L` | Service Catalog and User Criteria Script Execution | `P12a`, `P12b` | Merged `user_criteria` and `sc_cat_item_producer`: both occupy the delegated `catalog_admin`/`user_criteria_admin` boundary, write `sys_update_xml`/`sys_update_version`, and trigger over `/api/sn_sc/servicecatalog/*` with equivalent telemetry footprints. |
| `TRR6AEB22.SNOW.M` | Sandboxed Query and Dynamic Filter Expression Evaluation | `P13a`, `P13b` | Merged inline `javascript:` queries and `sys_filter_option_dynamic`: both execute inside `KittyScriptEvaluator` (`rhino.sandbox`), are subject to `glide.security.sandbox_no_logging=true`, emit identical `sys_gs_incompatible_scripts` + `syslog` rejections on invalid syntax, and depend on `glide.parameter.dump.table_denylist` for `syslog_transaction.url` visibility. |

---

## 3. Empirical Answers to Stage 1 `[?]` Questions

1. **`P1` privilege gate (`security_admin`)**: Plain `admin` (`t1213_admin`, confirmed not holding `security_admin`) executed `POST /sys.scripts.do` directly (`HTTP 200`). `security_admin` elevation is **not** required on stock Brazil.
2. **`P2` Fix Script logging**: Running `sys_script_fix` via `com.snc.apps.ScriptFixXMLHttpProcessor` wrote **0 rows** to `sys_script_execution_history`, **0 rows** to `syslog` (`ScriptBackgroundCheck`), **0 rows** to `sys_execution_tracker`, and **0 rows** to `syslog_transaction` (for `/xmlhttp.do`). Execution was logged solely to **`sys_progress_worker`** (`name="Fix Script: <name>"`, `state="complete"`, `message="*** Script: ..."`), alongside `sys_update_xml`/`sys_update_version` for definition authoring.
3. **`P3a` vs. `P3b` metadata & persistence gap**: **Both** `sysauto_script` (`extends sysauto`, not `sys_metadata`) and `sys_trigger` bypassed `sys_update_xml` and `sys_update_version` completely. `P3a` ran as `t1213_admin` and remained in `sysauto_script` until deleted; `P3b` ran as **`system`** and **self-deleted** (`HTTP 404` immediately post-execution), leaving zero database copy of the executed script.
4. **`sys_audit` default coverage across script tables**: Even though `sys_dictionary` marks `audit=true` on `sys_script`, `sys_script_include`, `sys_script_fix`, `sys_ui_action`, `sp_widget`, and `sys_processor`, initial `POST` inserts produced **0 `sys_audit` rows** across every tested table. Only `DELETE` emitted `sys_audit` (`fieldname="DELETED"`), and `sp_widget` / `sc_cat_item_producer` additionally wrote `sys_audit_delete`.
5. **`sys_update_xml` & `sys_update_version` via REST Table API**: All `sys_metadata`-descended tables (`P2`, `P4`, `P5`, `P6a`, `P7`, `P8`, `P9`, `P10`, `P11`, `P12a`, `P12b`, `P13b`) wrote both `sys_update_xml` and `sys_update_version` when created via REST Table API, storing the **verbatim script body inside the XML `payload`**. Deleting the record overwrote `sys_update_xml.action` to `"DELETE"` (while still preserving the script inside `payload`), and `sys_update_version` retained both `INSERT_OR_UPDATE` and `DELETE` versions.
6. **`P5` GlideAjax (`/xmlhttp.do`) transaction logging**: `/xmlhttp.do` requests (`P2` and `P5`) require the `X-UserToken` CSRF header (otherwise returning `HTTP 401 <xml error="invalid token"/>`) and emit **0 `syslog_transaction` records** on stock Brazil.
7. **`P6b` legacy `sys_processor` status**: `POST /api/now/table/sys_processor` returned `HTTP 403` even as `admin`, with `syslog_transaction` recording `http_response_code="200"` and `output_length="0"`.
8. **`P7` UI Action telemetry**: `POST /incident.do` with `sys_action=atomic_t1059_007_p7` logged `syslog_transaction` with `type="form"`, `http_response_code="302"`, and preserved both `sys_action` and `sys_action_id` in `url` (because `incident` is not in `glide.parameter.dump.table_denylist`).
9. **`P9` Flow Designer / Workflow Studio default logging**: Under default `com.glide.hub.flow_engine.log_level="WARN"`, executing a custom Action Script Step wrote 1 `sys_flow_context` row (`state="COMPLETE"`, `sys_created_by="t1213_admin"`), **0 `sys_flow_log` rows**, `sys_update_xml` / `sys_update_version` containing the Script Step source, and `syslog_transaction` calls to `/api/now/processflow/action/action_types/{id}/test`. The script itself ran as **`system`**.
10. **`P3` & `P10` async worker visibility**: Neither scheduled jobs (`P3a`/`P3b`) nor `sysevent_script_action` (`P10`) emitted `syslog_transaction` (`type="scheduler"`) rows on stock Brazil.
11. **`P11` & `P12` REST policies & tables**: `sn_sc/servicecatalog` was active for `x-sn-apikey`; `POST /api/now/import/imp_notification` succeeded using session cookie + `X-UserToken` without an API Key policy, writing `sys_import_set` (`mode="synchronous"`) and `sys_import_set_run`. Note that `sys_transform_map.script` accepts 4 parameters `(source, target, map, log)` (passing a 5th `isUpdate` parameter causes a `RhinoEcmaError`).
12. **`P13` Guarded Script (`KittyScriptEvaluator`) & denylist interaction**: Single-expression `javascript:gs.getUserName()` executed as `t1213_user` (matching live `sys_user` data), and `syslog_transaction.url` stripped the `javascript:` query on denylisted tables (`kb_knowledge`, `sys_user`) while retaining it on `incident`. Non-allowlisted syntax (`var x=1;x;`, multi-statement Dynamic Filter) triggered `com.glide.script.fencing.sandbox.KittyScriptEvaluator`, logging to both **`sys_gs_incompatible_scripts`** (`normalized_script`, `scope="rhino.sandbox"`, `pagetitle`) and `syslog` (`ServletErrorListener`). Calling a `sandbox_callable=true` Script Include succeeded silently (matching `INC0008001`) while **`glide.security.sandbox_no_logging=true` suppressed `gs.info()`**.

---

## 4. Confirmed Blind Spots & Default-Logging Caveats

- **`/xmlhttp.do` absent from `syslog_transaction`**: Both Fix Script execution (`P2`) and GlideAjax Script Include invocation (`P5`) produce zero `syslog_transaction` rows when invoked over `/xmlhttp.do`.
- **Scheduler bypass of `sys_update_xml` / `sys_update_version`**: `sysauto_script` (`P3a`) and `sys_trigger` (`P3b`) write zero update-set or version-history records, and Run Once `sys_trigger` rows self-delete upon completion.
- **No default `sys_audit` rows on initial script insert**: Script definitions rely on `sys_update_xml` and `sys_update_version` rather than `sys_audit` for creation visibility.
- **Selective `security_log_0.txt` (`SECLOG`) coverage**: Logs `BACKGROUND_SCRIPT_EXECUTION` (`P1`) and `GLIDE_RECORD_ACCESS` on `sys_ws_definition` (`P6a`) and `sysevent_script_action` (`P10`) inserts, but omits `P2`, `P3`, `P4`, `P7`, `P8`, `P9`, `P11`, `P12`, and `P13`.
- **Silent sandbox logging (`glide.security.sandbox_no_logging=true`)**: Valid `KittyScriptEvaluator` expressions and `sandbox_callable=true` Script Includes suppress `gs.info()` output and generate zero `syslog` or `sys_gs_incompatible_scripts` entries.
- **URL parameter redaction on denylisted tables**: `javascript:` payloads targeting tables in `glide.parameter.dump.table_denylist` (`sys_user`, `kb_knowledge`, etc.) are stripped from `syslog_transaction.url`.
- **`sys_flow_log` silent under default `WARN` threshold**: Flow Designer Script Steps write `sys_flow_context` headers, but `sys_flow_log` remains empty unless `com.glide.hub.flow_engine.log_level` is lowered or an explicit Log step is present.

---

## 5. Sanitized Field Observations (for DDMs)

### `TRR6AEB22.SNOW.A` (Ad-Hoc Background Script)
```json
{
  "syslog_transaction": { "type": "other", "url": "/sys.scripts.do?...&script=..." },
  "syslog": { "source": "ScriptBackgroundCheck", "sys_created_by": "t1213_admin" },
  "sys_script_execution_history": { "executed_by": "<user_sys_id>", "script": "<verbatim>", "result": "<output>" },
  "security_log_0.txt": { "event": "BACKGROUND_SCRIPT_EXECUTION", "url": "/sys.scripts.do" }
}
```

### `TRR6AEB22.SNOW.B` (Stored Fix Script)
```json
{
  "sys_update_xml": { "type": "Fix Script", "name": "sys_script_fix_<sys_id>", "payload": "<xml_with_script>" },
  "sys_progress_worker": { "name": "Fix Script: <name>", "state": "complete", "state_code": "success" }
}
```

### `TRR6AEB22.SNOW.C` (System Scheduler Script — `sysauto_script` / `sys_trigger`)
```json
{
  "syslog_transaction": { "type": "rest", "url": "/api/now/table/sysauto_script? | /api/now/table/sys_trigger?" },
  "sys_trigger": { "trigger_type": "0", "executed_as": "system (self-deleted on Run Once)" }
}
```

### `TRR6AEB22.SNOW.F` & `TRR6AEB22.SNOW.J` (`SECLOG` `GLIDE_RECORD_ACCESS`)
```json
{
  "security_log_0.txt": {
    "event": "GLIDE_RECORD_ACCESS",
    "table": "sys_ws_definition | sysevent_script_action",
    "db_operation": "insert",
    "watched_field_values": "base_uri EQ /api/... | name EQ ... event_name EQ ..."
  }
}
```

### `TRR6AEB22.SNOW.I` (Workflow Studio Script Step)
```json
{
  "syslog_transaction": { "type": "rest", "url": "/api/now/processflow/action/action_types/{id}/test" },
  "sys_flow_context": { "name": "<action_name>", "state": "COMPLETE", "sys_created_by": "t1213_admin" },
  "sys_update_xml": { "name": "sys_hub_action_type_definition_<sys_id>", "payload": "<xml_with_script>" }
}
```

### `TRR6AEB22.SNOW.K` (Import Set Transform Map)
```json
{
  "syslog_transaction": { "type": "rest", "url": "/api/now/import/{staging_table}?" },
  "sys_import_set": { "table_name": "imp_notification", "mode": "synchronous" },
  "sys_import_set_run": { "set": "<import_set_sys_id>", "total": "1" }
}
```

### `TRR6AEB22.SNOW.M` (Sandboxed Query & Dynamic Filter)
```json
{
  "sys_gs_incompatible_scripts": {
    "scope": "rhino.sandbox",
    "pagetitle": "api/now/table/incident",
    "normalized_script": "var x=?;x;",
    "sys_created_by": "t1213_user"
  },
  "syslog": {
    "source": "com.glide.ui.ServletErrorListener",
    "level": "2",
    "message": "KittyScript validation failed ..."
  }
}
```
