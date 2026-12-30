# Stage 1 Hypotheses: TRR6AEB22 — Server-Side Script Execution (ServiceNow)

- **Local ID**: `TRR6AEB22`
- **External ID(s)**: `T1059.007`
- **Product / Platform**: ServiceNow (`snow`)
- **Status**: `hypothesized`

## Scope & Boundaries

- **In scope**: Executing arbitrary or attacker-controlled server-side Glide JavaScript inside the ServiceNow instance JVM (Mozilla Rhino runtime) across all native immediate, stored/metadata, scheduled, database-triggered, HTTP/AJAX/portal, workflow, event-driven, import-transform, catalog/criteria, and inline encoded-query `javascript:` evaluation surfaces.
- **Out of scope** (and why):
  - **Initial access, credential theft, and session cookie hijacking** (`T1078`, `T1539`): prerequisite access vectors outside script execution itself.
  - **Client-side browser JavaScript** (`sys_script_client`, `sys_ui_script`, Catalog Client Scripts, XSS): runs inside the victim browser rather than the ServiceNow instance JVM.
  - **Downstream payload techniques** already scoped to dedicated TRRs: repository collection via `GlideRecord` (`TRR013EE1` / `T1213`), credential/secret extraction (`T1552`), account/role manipulation (`T1098`), and persistence design nuances (`T1053` / `T1546`). `TRR6AEB22` models only the **execution mechanism and its native telemetry**.
  - **External MID Server host commands or JavaScript probes** (`ecc_queue`): execute on a MID Server host OS rather than the ServiceNow instance JVM.
  - **Update Set XML import** (`sys_remote_update_set` / `sys_update_xml`): acts as a transport/delivery mechanism for `sys_metadata` records rather than an independent script execution engine.
  - **Unauthenticated 0-day / n-day JVM sandbox-escape exploits**: platform defects patched by ServiceNow hotfixes; this TRR focuses on native authorized, delegated, and sandboxed evaluation surfaces.

---

## MECE Candidate Procedures (`P1`–`P13`)

Each candidate represents a hypothesized distinct architectural execution surface, trigger model, metadata table class, or privilege boundary. Temporary IDs (`P1`–`P13`) will be consolidated into canonical procedures (`TRR6AEB22.SNOW.A`, `B`, ...) in Stage 2 after empirical telemetry analysis.

| Candidate | Proposed Name | Execution Surface / Mechanism | Required Privileges | Expected Overlap / Merge Suspect | Paired ART Test |
| --- | --- | --- | --- | --- | --- |
| `P1` | Ad-Hoc Background Script Execution | `POST /sys.scripts.do` (synchronous Rhino eval; no `sys_metadata` record) | `admin` (verify if `security_admin` elevation is required on Brazil `[?]`) | Baseline immediate exec; distinct from stored `sys_metadata` paths | `T1059.007` Test #1 (`P1`) |
| `P2` | Stored Fix Script Execution | `sys_script_fix` record run via UI action / progress worker or app upgrade | `admin` | Check overlap with `P1` (`sys_script_execution_history` / `ScriptBackgroundCheck`) `[?]` | `T1059.007` Test #2 (`P2`) |
| `P3` | Scheduled Script & Direct Trigger Execution | `P3a`: `sysauto_script` (metadata); `P3b`: direct `sys_trigger` (operational queue) | `admin` | Compare metadata-backed `P3a` vs. ephemeral `P3b` (hypothesized `sys_update_xml` bypass) | `T1059.007` Tests #3 & #4 (`P3a`, `P3b`) |
| `P4` | Database-Triggered Business Rule Execution | `sys_script` (`before`/`after`/`async` hook on insert/update/query/delete) | `admin` (or scoped app developer) | Check shared `sys_update_xml`/`sys_update_version` trail vs. `P2`/`P3a`/`P5` | `T1059.007` Test #5 (`P4`) |
| `P5` | Script Include & GlideAjax Invocation | `sys_script_include` (`client_callable=true` `AbstractAjaxProcessor`) via `/xmlhttp.do` | `admin` to author; authenticated user to invoke | Distinct `/xmlhttp.do` synchronous AJAX trigger path | `T1059.007` Test #6 (`P5`) |
| `P6` | Custom HTTP Endpoint Script Execution | `P6a`: Scripted REST API (`sys_ws_operation`); `P6b`: Legacy Processor (`sys_processor`) | `admin` / `web_service_admin` to author; caller per auth policy (optionally public) | Compare modern REST vs. legacy `*.do` processor (verify if `P6b` active on Brazil) | `T1059.007` Tests #7 & #8 (`P6a`, `P6b`) |
| `P7` | Server-Side UI Action Execution | `sys_ui_action` (`client=false`) invoked via `POST /{table}.do` (`sys_action=...`) | `admin` / `ui_action_admin` `[?]` to author; record access to invoke | Distinct form-submission trigger (`type=form`) | `T1059.007` Test #9 (`P7`) |
| `P8` | Service Portal Widget Server Script | `sp_widget` invoked via `GET/POST /api/now/sp/widget/{sys_id}` | `admin` / `sp_admin` to author; portal user or `guest` if `public=true` | Distinct delegated Service Portal REST surface (`/api/now/sp/*`) | `T1059.007` Test #10 (`P8`) |
| `P9` | Workflow Studio / Flow Designer Script Step | `sys_hub_action_type_definition` / `sys_hub_step_instance` custom Action | `action_designer` (delegated non-admin, MDSec vector) or `admin` | Distinct Flow Engine runtime (`sys_flow_context`, `sys_flow_log`) & system-context exec | `T1059.007` Test #11 (`P9`) |
| `P10` | Event-Driven Script Action Execution | `sysevent_script_action` (and `sysevent_in_email_action`) dispatched from `sysevent` | `admin` to author; event generator (may be low-priv) to trigger | Compare async worker telemetry with `P3` (`sys_trigger`) `[?]` | `T1059.007` Test #12 (`P10`) |
| `P11` | Import Set Transform Map Script Execution | `sys_transform_map` (`run_script=true`) / `sys_transform_script` via Import Set API | `import_admin` / `import_transformer` (MDSec vector) or `admin` | Distinct staging-table / transform runtime (`sys_import_set`, `sys_import_set_run`) | `T1059.007` Test #13 (`P11`) |
| `P12` | Delegated Catalog & User Criteria Script | `P12a`: `user_criteria` (`advanced=true`); `P12b`: `sc_cat_item_producer` | `catalog_admin` / `user_criteria_admin` (MDSec vector) or `admin` | Compare entitlement-eval trigger vs. Record Producer submission trigger | `T1059.007` Tests #14 & #15 (`P12a`, `P12b`) |
| `P13` | Inline `javascript:` Filter & Dynamic Filter Eval | `P13a`: `sysparm_query` / `sys_report.filter`; `P13b`: `sys_filter_option_dynamic` | Low-priv (`itil`/`report_user`) for `P13a`; `admin` to define `P13b` | Distinct sandboxed inline evaluator (Guarded Script Evaluator) — no custom script record in `P13a` | `T1059.007` Tests #16 & #17 (`P13a`, `P13b`) |

---

## Detailed Candidate Breakdown & Theorized Telemetry

### `P1`: Ad-Hoc Background Script Execution (`POST /sys.scripts.do`)

- **Mechanics**: Privileged user loads `/sys.scripts.do` (obtaining CSRF token `sysparm_ck`) and submits an arbitrary server-side Glide JavaScript payload via `POST /sys.scripts.do` for immediate synchronous execution in Global (or selected) scope without persisting a `sys_metadata` record.
- **Prerequisites / Privileges**: `admin` role and authenticated UI session cookie (x-sn-apikey rejected on `*.do`). Verify whether `security_admin` elevation is required on stock Brazil `[?]`.
- **Theorized Telemetry**:
  - `syslog_transaction`: `type=other`, `url=/sys.scripts.do?...&script=...` (verbatim script verified on Brazil in `TRR013EE1`).
  - `syslog`: `source=ScriptBackgroundCheck` containing verbatim script (verified on Brazil).
  - `sys_script_execution_history`: `executed_by`, verbatim `script`, `result`, linked `transaction` (verified on Brazil).
  - `security_log_0.txt` (node log / LES): `BACKGROUND_SCRIPT_EXECUTION` (verified on Brazil); `PPROCESS_ACCESS_DENIED` on unauthorized access.
  - Expected blind spots / gaps: Writes no `sys_update_xml`, `sys_update_version`, or `sys_audit` rows `[?]`.
- **Distinguishing Signal (Merge Criterion)**: Baseline reference surface for synchronous unstored execution. Any stored candidate (`P2`–`P12`) that does **not** emit `ScriptBackgroundCheck` / `sys_script_execution_history` stays distinct.

### `P2`: Stored Fix Script Execution (`sys_script_fix`)

- **Mechanics**: Adversary creates or updates a `sys_script_fix` record storing server-side JavaScript, then triggers it manually in the foreground or background (**Run Fix Script** UI action / `sys_execution_tracker` worker) or during application installation/upgrade.
- **Prerequisites / Privileges**: `admin` role to write `sys_script_fix` and invoke **Run Fix Script**.
- **Theorized Telemetry**:
  - `sys_update_xml` & `sys_update_version`: records script creation/modification with XML payload `[?]`.
  - `sys_execution_tracker`: tracks Run Fix Script execution metadata (`name`, `state`, `source_table`) `[?]`.
  - `syslog_transaction`: records UI form/processor POST triggering execution (`type=form` or `xmlhttp`) `[?]`.
  - `syslog`: explicit `gs.info()` output only; hypothesized **no** `ScriptBackgroundCheck` entry `[?]`.
  - `sys_script_execution_history`: hypothesized **zero** rows `[?]`.
  - `sys_audit`: hypothesized **zero** rows by default `[?]`.
- **Distinguishing Signal (Merge Criterion)**: Distinct from `P1` if it bypasses `sys_script_execution_history` and `ScriptBackgroundCheck` while using `sys_execution_tracker` and `sys_update_xml`.

### `P3`: Scheduled Script Execution (`sysauto_script`) & Direct Scheduler Trigger (`sys_trigger`)

- **Mechanics**:
  - **`P3a` (`sysauto_script`)**: Adversary creates a metadata-backed Scheduled Script Execution (`run_type=once` or recurring) which spawns a runtime `sys_trigger` job executing asynchronously as a scheduler worker.
  - **`P3b` (`sys_trigger`)**: Adversary inserts a job directly into the operational `sys_trigger` queue (`trigger_type=0`, `script=...`) — or calls `ScheduleOnce` from another script — executing asynchronously without a `sysauto_script` definition.
- **Prerequisites / Privileges**: `admin` role (direct Table API/UI write to `sysauto_script` or `sys_trigger`).
- **Theorized Telemetry**:
  - `P3a`: `sys_update_xml` & `sys_update_version` record `sysauto_script` definition `[?]`; `syslog_transaction` logs creation (`type=rest` or `form`).
  - `P3b`: hypothesized to **bypass** `sys_update_xml` and `sys_update_version` entirely `[?]`, and Run Once `sys_trigger` rows are hypothesized to **self-delete** after execution, leaving zero stored copy of the script body `[?]`.
  - Both: `syslog_transaction` may record execution with `type=scheduler` `[?]` (without script body); `sys_audit` hypothesized **zero** rows `[?]`.
- **Distinguishing Signal (Merge Criterion)**: Keep `P3a` and `P3b` separate if `P3a` writes `sys_update_xml`/`sys_update_version` while `P3b` bypasses metadata tracking and self-deletes from `sys_trigger`.

### `P4`: Database-Triggered Business Rule Execution (`sys_script`)

- **Mechanics**: Adversary creates or modifies a Business Rule (`sys_script`) attached to a target table (`when=before|after|async`, triggered on `insert`/`update`/`query`/`delete`). Subsequent ORM/database activity invokes the script inside the transaction (or asynchronously for `async` rules).
- **Prerequisites / Privileges**: `admin` role (or delegated scoped-app developer inside scope).
- **Theorized Telemetry**:
  - `sys_update_xml` & `sys_update_version`: records `sys_script` XML definition `[?]`.
  - `syslog_transaction`: logs CRUD API/UI call creating the rule, plus the triggering table operation (neither reveals that the Business Rule executed or its script body) `[?]`.
  - `sys_audit`: hypothesized **zero** rows on `sys_script` by default `[?]`.
  - Expected blind spots / gaps: No dedicated Business Rule execution history table under default settings `[?]`.
- **Distinguishing Signal (Merge Criterion)**: Distinct table-hook execution trigger tied to CRUD/query operations on any table; note overlap in `sys_update_xml` authoring trail with `P2`/`P3a`/`P5`.

### `P5`: Script Include & GlideAjax Server-Side Invocation (`sys_script_include` + `/xmlhttp.do`)

- **Mechanics**: Adversary creates or modifies a `sys_script_include` (`client_callable=true`, extending `AbstractAjaxProcessor`) and invokes its server-side method via `GET/POST /xmlhttp.do?sysparm_processor=<ClassName>&sysparm_name=<method>`.
- **Prerequisites / Privileges**: `admin` to author `sys_script_include`; any authenticated user matching ACLs to invoke `/xmlhttp.do`.
- **Theorized Telemetry**:
  - `sys_update_xml` & `sys_update_version`: records `sys_script_include` XML definition `[?]`.
  - `syslog_transaction`: creation (`type=rest`/`form`) plus invocation at `/xmlhttp.do` (`type=xmlhttp` or `other` `[?]`); check whether `sysparm_processor` and `sysparm_name` survive in `url` `[?]`.
  - `sys_audit`: hypothesized **zero** rows on `sys_script_include` `[?]`.
- **Distinguishing Signal (Merge Criterion)**: Distinct synchronous `/xmlhttp.do` GlideAjax invocation surface callable by low-privilege sessions.

### `P6`: Custom HTTP Endpoint Script Execution (`sys_ws_operation` & `sys_processor`)

- **Mechanics**:
  - **`P6a` (Scripted REST API)**: Adversary creates a `sys_ws_definition` and `sys_ws_operation` (`operation_script`) exposing custom server-side JS at `/api/<namespace>/<resource>`, optionally with `requires_authentication=false`.
  - **`P6b` (Legacy Scripted Processor)**: Adversary creates a `sys_processor` record (`path=<slug>`, `type=script`) exposing server-side JS at `/{slug}.do`.
- **Prerequisites / Privileges**: `admin` or `web_service_admin` (`P6a`); `admin` (`P6b`). Verify whether `sys_processor` creation/execution is still permitted on Brazil `[?]`.
- **Theorized Telemetry**:
  - `sys_update_xml` & `sys_update_version`: records `sys_ws_definition`, `sys_ws_operation`, or `sys_processor` XML definition `[?]`.
  - `syslog_transaction`: creation plus inbound invocation (`type=rest` on `/api/<ns>/...` for `P6a`; `type=other`/`form` on `/{slug}.do` for `P6b`) `[?]`.
  - `sys_audit`: hypothesized **zero** rows `[?]`.
- **Distinguishing Signal (Merge Criterion)**: Distinct attacker-defined HTTP route surface (modern REST router vs. legacy `*.do` servlet). Merge `P6b` only if deprecated/blocked or if telemetry is indistinguishable from `P6a`.

### `P7`: Server-Side UI Action Execution (`sys_ui_action`)

- **Mechanics**: Adversary creates a server-side UI Action (`client=false`, `form_button=true` or `list_action=true`) containing Glide JavaScript, then triggers it via Classic UI form submission (`POST /{table}.do` with `sys_action=<action_name>`).
- **Prerequisites / Privileges**: `admin` or `ui_action_admin` `[?]` to author; read/write access on target record to click button.
- **Theorized Telemetry**:
  - `sys_update_xml` & `sys_update_version`: records `sys_ui_action` XML definition `[?]`.
  - `syslog_transaction`: logs `POST /{table}.do` (`type=form`); verify whether `sys_action` parameter is preserved in `url` (or stripped on denylisted tables) `[?]`.
  - `sys_audit`: hypothesized **zero** rows `[?]`.
- **Distinguishing Signal (Merge Criterion)**: Distinct interactive form-submission trigger (`sys_action`) and potential `ui_action_admin` role boundary.

### `P8`: Service Portal Widget Server Script Execution (`sp_widget`)

- **Mechanics**: Adversary creates or modifies an `sp_widget` record's server `script` field (optionally setting `public=true` for unauthenticated execution) and triggers it via `GET/POST /api/now/sp/widget/{sys_id}`.
- **Prerequisites / Privileges**: `admin` or `sp_admin` to author; portal user (or `guest` if `public=true`) to invoke.
- **Theorized Telemetry**:
  - `sys_update_xml` & `sys_update_version`: records `sp_widget` XML definition `[?]`.
  - `syslog_transaction`: `type=rest`, `url=/api/now/sp/widget/{sys_id}` (query params preserved on Service Portal endpoints, verified in `TRR013EE1`).
  - `syslog`: conditional `ServletErrorListener` if called without `portalId` (verified in `TRR013EE1`).
  - `sys_audit`: hypothesized **zero** rows `[?]`.
- **Distinguishing Signal (Merge Criterion)**: Distinct delegated `sp_admin` authoring role and unauthenticated `guest` invocation path via `/api/now/sp/widget/*`.

### `P9`: Workflow Studio / Flow Designer Script Step Execution (`sys_hub_action_type_definition` / `sys_hub_step_instance`)

- **Mechanics**: Adversary holding `action_designer` (delegated non-admin role highlighted by MDSec) creates a custom Action in Workflow Studio / Flow Designer containing a **Script Step** configured to run as **System User**, then executes it via **Test** or a triggering flow.
- **Prerequisites / Privileges**: `action_designer` (non-admin) or `admin`.
- **Theorized Telemetry**:
  - `sys_flow_context`: records runtime execution context for the Action/Flow `[?]`.
  - `sys_flow_log`: records engine/log step entries gated by `com.glide.hub.flow_engine.log_level` `[?]`.
  - `sys_update_xml` & `sys_update_version`: records Action and Step definitions `[?]`.
  - `syslog_transaction`: logs Workflow Studio REST calls triggering creation/Test `[?]`.
  - `sys_audit`: hypothesized **zero** rows `[?]`.
- **Distinguishing Signal (Merge Criterion)**: Distinct non-admin privilege escalation vector (`action_designer` → System User) and Flow Engine runtime telemetry (`sys_flow_context`, `sys_flow_log`).

### `P10`: Event-Driven Script Action Execution (`sysevent_script_action` / `sysevent_in_email_action`)

- **Mechanics**: Adversary registers or reuses a platform event name (`sysevent_register`), creates a `sysevent_script_action` bound to that event, and triggers asynchronous execution by queueing an event into `sysevent` (via Table API, `gs.eventQueue`, or normal user activity; `sysevent_in_email_action` similarly fires on inbound email processing). Runs asynchronously in system context.
- **Prerequisites / Privileges**: `admin` to author `sysevent_script_action`; event generation may be performed by lower-privilege actions or integrations.
- **Theorized Telemetry**:
  - `sysevent`: records the queued event (`name`, `parm1`, `parm2`, `user_name`, `process_on`) `[?]`.
  - `sys_update_xml` & `sys_update_version`: records `sysevent_script_action` XML definition `[?]`.
  - `syslog_transaction`: logs `POST /api/now/table/sysevent` (if API-triggered); check whether background event processing emits `type=scheduler` `[?]`.
  - `sys_audit`: hypothesized **zero** rows `[?]`.
- **Distinguishing Signal (Merge Criterion)**: Distinct decoupled `sysevent` dispatch path where the trigger event is recorded separately from handler definition and execution runs asynchronously under system context.

### `P11`: Import Set Transform Map Script Execution (`sys_transform_map` / `sys_transform_script`)

- **Mechanics**: Adversary creates or modifies a `sys_transform_map` (`run_script=true`) or child `sys_transform_script` (e.g., `onBefore`), then sends a row to the staging table via Import Set REST API (`POST /api/now/import/{staging_table}`) to execute server-side JavaScript during transformation (MDSec escalation vector).
- **Prerequisites / Privileges**: `import_admin` / `import_transformer` (delegated non-admin) or `admin`.
- **Theorized Telemetry**:
  - `sys_import_set` & `sys_import_set_run`: records import batch, staging table, state, and timestamp `[?]`.
  - `sys_update_xml` & `sys_update_version`: records `sys_transform_map` / `sys_transform_script` `[?]`.
  - `syslog_transaction`: `type=rest`, `url=/api/now/import/{staging_table}` `[?]`.
  - `sys_audit`: hypothesized **zero** rows on `sys_transform_map` `[?]`.
- **Distinguishing Signal (Merge Criterion)**: Distinct delegated import role boundary (`import_admin`/`import_transformer`) and Import Set execution telemetry (`sys_import_set`, `sys_import_set_run`).

### `P12`: Delegated Service Catalog & User Criteria Script Execution (`user_criteria` & `sc_cat_item_producer`)

- **Mechanics**:
  - **`P12a` (`user_criteria`)**: Adversary with `user_criteria_admin` / `catalog_admin` creates an `advanced=true` User Criteria record whose `script` evaluates server-side whenever catalog or knowledge entitlement checks run (MDSec escalation vector).
  - **`P12b` (`sc_cat_item_producer`)**: Adversary with `catalog_admin` creates a Record Producer whose server-side `script` runs on submission via `POST /api/sn_sc/servicecatalog/items/{sys_id}/submit_producer`.
- **Prerequisites / Privileges**: `user_criteria_admin` / `catalog_admin` (delegated non-admin) or `admin`; caller requires Service Catalog API/UI access.
- **Theorized Telemetry**:
  - `sys_update_xml` & `sys_update_version`: verify whether `user_criteria` (data vs. metadata?) and `sc_cat_item_producer` record here `[?]`.
  - `syslog_transaction`: `GET /api/sn_sc/servicecatalog/items` (`P12a`) or `POST /api/sn_sc/servicecatalog/items/{sys_id}/submit_producer` (`P12b`) `[?]`.
  - `sys_audit`: verify whether `user_criteria` or `sc_cat_item_producer` is audited `[?]`.
- **Distinguishing Signal (Merge Criterion)**: Distinct delegated catalog/entitlement roles (`catalog_admin`, `user_criteria_admin`). Keep `P12a` and `P12b` distinct if `user_criteria` skips `sys_update_xml` or triggers implicitly across unrelated reads.

### `P13`: Indirect Dynamic Expression & Encoded-Query `javascript:` Filter Evaluation

- **Mechanics**:
  - **`P13a` (Ad-hoc `javascript:` in `sysparm_query` / `sys_report.filter`)**: Low-privilege user passes `javascript:<expr>` inside an encoded query parameter (e.g., `GET /api/now/table/incident?sysparm_query=short_description=javascript:gs.getUserName()`) or a `sys_report` filter. Executed inline inside the restricted Script Sandbox / Guarded Script Evaluator.
  - **`P13b` (`sys_filter_option_dynamic`)**: Privileged user defines a reusable Dynamic Filter Option record (`script=...`) referenced by queries via `<field>DYNAMIC<sys_id>`.
- **Prerequisites / Privileges**: Low-privilege user (`itil` / `report_user`) for `P13a`; `admin` to define `P13b` (low-privilege user to invoke).
- **Theorized Telemetry**:
  - `P13a`: `syslog_transaction.url` retains `javascript:` on non-denylisted tables (`incident`) `[?]` while **stripping** it on denylisted tables (`kb_knowledge`, verified denylist behavior in `TRR013EE1`). Guarded Script Evaluator rejections hypothesized to log to `syslog` or `localhost_log` `[?]`. `sys_report` writes `sys_audit` (verified in `TRR013EE1`).
  - `P13b`: `sys_update_xml` / `sys_update_version` for `sys_filter_option_dynamic` definition `[?]`; `syslog_transaction` shows `<field>DYNAMIC<sys_id>` on non-denylisted tables `[?]`.
- **Distinguishing Signal (Merge Criterion)**: Distinct low-privilege inline evaluation surface governed by Script Sandbox / Guarded Script Evaluator; `P13a` leaves no script metadata record at all.

---

## Open Verification Questions (`[?]`)

Concrete empirical questions that lab execution must answer before Stage 2 consolidation:

1. `[?]` **`P1` privilege gate**: Does `POST /sys.scripts.do` on stock ServiceNow Brazil require `security_admin` elevation, or is plain `admin` sufficient?
2. `[?]` **`P2` Fix Script logging**: Does executing `sys_script_fix` via **Run Fix Script** write to `sys_script_execution_history`, `syslog` (`ScriptBackgroundCheck`), or **only** `sys_execution_tracker` / `syslog_transaction`?
3. `[?]` **`P3a` vs. `P3b` metadata & persistence gap**: Does inserting directly into `sys_trigger` (`trigger_type=0`) bypass `sys_update_xml` and `sys_update_version` and self-delete upon completion, leaving zero stored copy of the script body?
4. `[?]` **`sys_audit` default coverage across script tables**: Confirm which (if any) of `sys_script_fix`, `sysauto_script`, `sys_trigger`, `sys_script`, `sys_script_include`, `sys_ws_operation`, `sys_processor`, `sys_ui_action`, `sp_widget`, `sys_hub_action_type_definition`, `sysevent_script_action`, `sys_transform_map`, `user_criteria`, `sc_cat_item_producer`, and `sys_filter_option_dynamic` write to `sys_audit` by default.
5. `[?]` **`sys_update_xml` & `sys_update_version` via REST Table API**: Do records inserted/updated via `POST /api/now/table/<script_table>` generate `sys_update_xml` and `sys_update_version` entries identically to Classic UI saves?
6. `[?]` **`P5` GlideAjax (`xmlhttp.do`) transaction logging**: What is `syslog_transaction.type` for `/xmlhttp.do`, and are `sysparm_processor` and `sysparm_name` preserved verbatim in `syslog_transaction.url`?
7. `[?]` **`P6b` legacy `sys_processor` status**: Is `sys_processor` creation and `/{path}.do` execution still allowed on stock ServiceNow Brazil, or disabled/restricted in favor of Scripted REST APIs?
8. `[?]` **`P7` UI Action telemetry & role boundary**: Does `syslog_transaction` record `sys_action=<action_name>` on `POST /{table}.do`, and can `ui_action_admin` author arbitrary server-side `sys_ui_action` scripts?
9. `[?]` **`P9` Flow Designer / Workflow Studio default logging**: Under stock `com.glide.hub.flow_engine.log_level`, what rows appear in `sys_flow_context` and `sys_flow_log` when an `action_designer` runs a custom Action Script Step as System User?
10. `[?]` **`P3` & `P10` async worker visibility**: Do asynchronous executions of `sys_trigger` and `sysevent_script_action` produce `syslog_transaction` rows (`type=scheduler`), and do those rows contain any link to the executed script or event?
11. `[?]` **`P11` & `P12` delegated non-admin REST policies & tables**: Which `sys_api_access_policy` entries are needed for `POST /api/now/import/{staging_table}` (`now/import`) and `POST /api/sn_sc/servicecatalog/items/{sys_id}/submit_producer` (`sn_sc/servicecatalog`), and what rows appear in `sys_import_set` / `sys_import_set_run`?
12. `[?]` **`P13` Guarded Script Evaluator & denylist interaction**: On ServiceNow Brazil, (a) does `javascript:gs.getUserName()` execute in `sysparm_query`, (b) where are blocked expressions like `javascript:var x=1;x;` logged (`syslog` vs. `localhost_log` vs. silent), and (c) does `glide.parameter.dump.table_denylist` strip `javascript:` payloads on `kb_knowledge` while exposing them on `incident`?
