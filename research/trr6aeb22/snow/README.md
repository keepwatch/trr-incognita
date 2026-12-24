# Server-Side Script Execution (ServiceNow)

## Metadata

| Key | Value |
| --- | --- |
| ID | TRR6AEB22 |
| External IDs | [T1059.007] |
| Tactics | Execution |
| Platforms | ServiceNow |
| Contributors | Research Contributor |

### Scope Statement

This report documents the native platform mechanisms through which server-side
Glide JavaScript executes inside a ServiceNow instance's embedded Mozilla Rhino
JVM runtime, including ad-hoc administrative consoles, metadata-stored scripts,
system scheduler triggers, HTTP/AJAX/portal handlers, Flow Engine script steps,
event actions, import transforms, service catalog hooks, and sandboxed query
filters. It serves as the cross-cutting prerequisite TRR referenced by
downstream ServiceNow reports (such as [`TRR013EE1`][trr-t1213] Procedure J).

Initial access, credential or session cookie theft, client-side browser
JavaScript (`sys_script_client`, `sys_ui_script`, Catalog Client Scripts),
downstream payload objectives (repository collection, credential extraction,
role modification), remote MID Server host probes (`ecc_queue`), Update Set XML
transport, and unauthenticated platform sandbox-escape vulnerabilities are out
of scope.

Empirical observations in this report were validated against a ServiceNow
Brazil release instance (`glide-brazil-08-25-2026__patch2m-11-05-2026`) under
default instance logging settings.

## Technique Overview

ServiceNow is an enterprise [Trusted Service Infrastructure (TSI)][tsi-ref]
platform whose business logic, automation, portals, and integrations are built
on server-side JavaScript running inside a Mozilla Rhino engine embedded in the
instance JVM. Because server-side scripts interact directly with the database
via `GlideRecord` (which bypasses table and field ACLs) and frequently execute
asynchronously under the `system` user, arbitrary server-side script execution
provides broad control over instance data, roles, and workflow behavior.

As documented in red team research such as [MDSec's ServiceNow
study][mdsec-snow], server-side scripting is not limited to full `admin`
accounts. Delegated functional roles—including `action_designer`,
`catalog_admin`, `user_criteria_admin`, `import_admin`, `sp_admin`, and
`web_service_admin`—permit authoring server-side scripts within specific
subsystems that execute inside the platform JVM. Across ServiceNow's thirteen
distinct execution surfaces, authoring records, trigger endpoints, execution
identities, and native telemetry coverage vary substantially.

## Technical Background

### Server-Side JavaScript Runtime and Scopes

Platform-wide architecture, `GlideRecord` vs. `GlideRecordSecure`, and
`glide.parameter.dump.table_denylist` behavior are maintained centrally in the
[ServiceNow platform reference][snow-platform],
[`DEFENSIVE_RECOMMENDATIONS.md`][snow-defensive], and
[`INGESTION.md`][snow-ingestion]. Execution-specific mechanics validated on
ServiceNow Brazil include:

- **Execution contexts**: Ad-hoc Background Scripts (`POST /sys.scripts.do`),
  Fix Scripts (`sys_script_fix`), and user-triggered synchronous handlers
  execute in the invoking user's session context unless elevated, whereas direct
  `sys_trigger` jobs, Flow Designer custom Action Script Steps, and
  `sysevent_script_action` handlers execute asynchronously under the `system`
  user.
- **`sys_metadata` tracking vs. operational tables**: Script tables descending
  from `sys_metadata` (`sys_script_fix`, `sys_script`, `sys_script_include`,
  `sys_ws_definition`, `sys_ws_operation`, `sys_ui_action`, `sp_widget`,
  `sys_hub_action_type_definition`, `sysevent_script_action`,
  `sys_transform_map`, `user_criteria`, `sc_cat_item_producer`, and
  `sys_filter_option_dynamic`) record authoring changes in `sys_update_xml` and
  `sys_update_version`, preserving the verbatim script source inside the XML
  `payload` column even after record deletion. By contrast, `sysauto_script`
  (extending `sysauto`) and `sys_trigger` (operational scheduler queue) bypass
  both `sys_update_xml` and `sys_update_version`.
- **Guarded Script Evaluator (`KittyScriptEvaluator`)**: Inline `javascript:`
  expressions in `sysparm_query` and `sys_filter_option_dynamic` execute inside
  `rhino.sandbox` (`com.glide.script.fencing.sandbox.KittyScriptEvaluator`).
  Valid single expressions and `sandbox_callable=true` Script Includes execute
  silently (`glide.security.sandbox_no_logging=true` suppresses `gs.info()`),
  whereas multi-statement or non-allowlisted expressions are rejected and
  recorded in `sys_gs_incompatible_scripts` and `syslog`
  (`com.glide.ui.ServletErrorListener`).

### Execution-Specific Native Telemetry Behavior

Empirical validation across all thirteen surfaces on stock Brazil established
five key platform-level observability properties:

1. **`/xmlhttp.do` omits `syslog_transaction`**: Invoking Fix Scripts via
   `com.snc.apps.ScriptFixXMLHttpProcessor` and GlideAjax Script Includes over
   `/xmlhttp.do` requires the `X-UserToken` header and writes zero
   `syslog_transaction` records.
2. **Initial script inserts omit `sys_audit`**: Although `sys_dictionary` sets
   `audit=true` on several script tables (`sys_script`, `sys_script_include`,
   `sys_script_fix`, `sys_ui_action`, `sp_widget`), initial REST `POST` inserts
   produced zero `sys_audit` rows; `sys_audit` logged only `fieldname=DELETED`
   upon cleanup.
3. **`sys_update_version` preserves deleted definitions**: Deleting a
   `sys_metadata` script record overwrites its single `sys_update_xml` row to
   `action=DELETE` (still retaining the script inside `payload`), whereas
   `sys_update_version` retains separate `INSERT_OR_UPDATE` and `DELETE` rows.
4. **Selective `security_log_0.txt` (`SECLOG`) coverage**: Per-node
   `security_log_0.txt` (streamed via Log Export Service) records
   `BACKGROUND_SCRIPT_EXECUTION` for `/sys.scripts.do` and
   `GLIDE_RECORD_ACCESS` on `sys_ws_definition` and `sysevent_script_action`
   inserts, plus `oauth_entity` update cascades on `sys_script_include` deletes.
5. **No default scheduler transaction rows**: Asynchronous script execution via
   `sysauto_script`, `sys_trigger`, and `sysevent_script_action` writes zero
   `syslog_transaction` rows.

## Procedures

| ID | Title | Tactic |
| --- | --- | --- |
| TRR6AEB22.SNOW.A | Ad-Hoc Background Script Execution | Execution |
| TRR6AEB22.SNOW.B | Stored Fix Script Execution | Execution |
| TRR6AEB22.SNOW.C | System Scheduler Script Execution | Execution |
| TRR6AEB22.SNOW.D | Database-Triggered Business Rule Execution | Execution |
| TRR6AEB22.SNOW.E | Script Include and GlideAjax Invocation | Execution |
| TRR6AEB22.SNOW.F | Scripted REST API Endpoint Execution | Execution |
| TRR6AEB22.SNOW.G | Server-Side UI Action Execution | Execution |
| TRR6AEB22.SNOW.H | Service Portal Widget Server Script Execution | Execution |
| TRR6AEB22.SNOW.I | Workflow Studio Script Step Execution | Execution |
| TRR6AEB22.SNOW.J | Event-Driven Script Action Execution | Execution |
| TRR6AEB22.SNOW.K | Import Set Transform Map Script Execution | Execution |
| TRR6AEB22.SNOW.L | Service Catalog and User Criteria Script Execution | Execution |
| TRR6AEB22.SNOW.M | Sandboxed Query and Dynamic Filter Expression Evaluation | Execution |

### Procedure A: Ad-Hoc Background Script Execution (`TRR6AEB22.SNOW.A`)

An operator holding an authenticated `admin` UI session loads
`GET /sys.scripts.do` to obtain a CSRF token (`sysparm_ck`) and submits an
arbitrary server-side script via `POST /sys.scripts.do` (`runscript=Run script`,
`sys_scope=global`) for immediate synchronous evaluation without persisting a
`sys_metadata` record. Empirical validation on Brazil confirmed that plain
`admin` is sufficient (`security_admin` elevation is not required), while
`x-sn-apikey` is rejected on `*.do` processors.

Unlike every stored script surface, `/sys.scripts.do` logs the verbatim script
body across four native surfaces: `syslog_transaction` (`type=other`,
`url=/sys.scripts.do?...&script=...`), `syslog`
(`source=ScriptBackgroundCheck`), `sys_script_execution_history` (`executed_by`,
`script`, `result`, `transaction`), and per-node `security_log_0.txt`
(`event=BACKGROUND_SCRIPT_EXECUTION`).

#### Detection Data Model

![DDM for TRR6AEB22.SNOW.A](ddms/trr6aeb22_snow_a.png)

The DDM highlights the multi-surface observability of ad-hoc Background Script
submission and execution across `syslog_transaction`, `syslog`,
`sys_script_execution_history`, and `security_log_0.txt`. Source JSON:
[`trr6aeb22_snow_a.json`][ddm-a].

### Procedure B: Stored Fix Script Execution (`TRR6AEB22.SNOW.B`)

An `admin` creates or modifies a Fix Script record in `sys_script_fix` and
executes it in either foreground or background mode via ServiceNow's
`Run Fix Script` modal, which dispatches `POST /xmlhttp.do` targeting
`com.snc.apps.ScriptFixXMLHttpProcessor` (`sysparm_background=false|true`,
requiring `X-UserToken`). Fix Scripts can also execute during application
installation or upgrade.

Empirical testing on Brazil showed a sharp contrast with Procedure A: executing
a Fix Script in both foreground and background modes wrote records to
`sys_progress_worker` (`name=Fix Script: <name>`, `state=complete`,
`state_code=success`, `message=<script output>`) and captured the script XML in
`sys_update_xml` and `sys_update_version`, while bypassing
`sys_script_execution_history`, `ScriptBackgroundCheck`, and
`syslog_transaction` (for `/xmlhttp.do`).

#### Detection Data Model

![DDM for TRR6AEB22.SNOW.B](ddms/trr6aeb22_snow_b.png)

The DDM captures `sys_update_xml` and `sys_update_version` on Fix Script
persistence, the unlogged `/xmlhttp.do` processor invocation, and the resulting
`sys_progress_worker` record. Source JSON: [`trr6aeb22_snow_b.json`][ddm-b].

### Procedure C: System Scheduler Script Execution (`TRR6AEB22.SNOW.C`)

An `admin` schedules asynchronous server-side script execution through either
of two entry points into ServiceNow's System Scheduler:

1. **Scheduled Script Execution (`sysauto_script`)**: Creating a record with
   `run_type=once` (or recurring schedule) spawns a corresponding scheduler job
   that executes under the configured `run_as` / creator user context.
2. **Direct Scheduler Trigger (`sys_trigger`)**: Inserting a `trigger_type=0`
   (Run Once) record directly into `sys_trigger`—or instantiating `ScheduleOnce`
   from another script—queues the script for immediate background worker
   execution under the `system` user.

Empirical testing on Brazil confirmed that both `sysauto_script` and
`sys_trigger` bypass `sys_update_xml` and `sys_update_version`, and neither
emits a scheduler transaction in `syslog_transaction`. Direct `sys_trigger`
Run-Once rows self-delete immediately upon completion (`HTTP 404`), leaving
only the inbound `POST /api/now/table/sys_trigger?` transaction (with POST body
omitted) and no stored copy of the executed script.

#### Detection Data Model

![DDM for TRR6AEB22.SNOW.C](ddms/trr6aeb22_snow_c.png)

The DDM models REST/UI job creation in `syslog_transaction`, transient queuing
in `sys_trigger`, and unlogged asynchronous worker execution. Source JSON:
[`trr6aeb22_snow_c.json`][ddm-c].

### Procedure D: Database-Triggered Business Rule Execution (`TRR6AEB22.SNOW.D`)

An `admin` (or scoped application developer) creates or modifies a Business
Rule (`sys_script`) bound to a target table (`when=before|after|async` on
`insert`, `update`, `query`, or `delete`). Whenever any caller performs a
matching database operation—even a read-only `GET /api/now/table/{table}` for a
`before query` rule—ServiceNow's ORM layer executes the script synchronously in
the triggering caller's context (or asynchronously for `async` rules).

Empirical testing confirmed that authoring the `sys_script` record writes
`sys_update_xml` (`type=Business Rule`) and `sys_update_version` containing the
verbatim script XML, whereas the triggering table transaction logs only the
ordinary table request with no native indicator that a Business Rule ran.

#### Detection Data Model

![DDM for TRR6AEB22.SNOW.D](ddms/trr6aeb22_snow_d.png)

The DDM isolates `sys_update_xml` and `sys_update_version` on rule authoring as
the primary native visibility chokepoint, since ORM hook execution produces no
native telemetry. Source JSON: [`trr6aeb22_snow_d.json`][ddm-d].

### Procedure E: Script Include and GlideAjax Invocation (`TRR6AEB22.SNOW.E`)

An `admin` creates or modifies a reusable Script Include (`sys_script_include`)
marked `client_callable=true` extending `AbstractAjaxProcessor`. Any
authenticated user permitted by ACLs can then invoke exposed methods directly
via `GET` or `POST /xmlhttp.do?sysparm_processor=<Class>&sysparm_name=<method>`
using a session cookie and `X-UserToken` header.

Empirical testing on Brazil confirmed that `/xmlhttp.do` rejects requests
missing `X-UserToken` (`HTTP 401 <xml error="invalid token"/>`) and, upon
successful `HTTP 200` execution, produces no `syslog_transaction` entry.
Authoring visibility resides in `sys_update_xml` (`type=Script Include`),
`sys_update_version`, and the `POST /api/now/table/sys_script_include?`
transaction; deleting the record additionally emits `GLIDE_RECORD_ACCESS` on
`oauth_entity` in `security_log_0.txt`.

#### Detection Data Model

![DDM for TRR6AEB22.SNOW.E](ddms/trr6aeb22_snow_e.png)

The DDM captures Script Include persistence in `sys_update_xml` and
`sys_update_version`, while both `/xmlhttp.do` dispatch and method execution
carry no native telemetry. Source JSON: [`trr6aeb22_snow_e.json`][ddm-e].

### Procedure F: Scripted REST API Endpoint Execution (`TRR6AEB22.SNOW.F`)

An `admin` or `web_service_admin` creates a Scripted REST API definition
(`sys_ws_definition`) and resource operation (`sys_ws_operation`) containing an
`operation_script`, exposing server-side JavaScript at
`/api/{namespace}/{service_id}/{relative_path}` (optionally with
`requires_authentication=false`).

Empirical testing on Brazil showed that creating `sys_ws_definition` emits
`GLIDE_RECORD_ACCESS` (`table=sys_ws_definition`, `db_operation=insert`,
`watched_field_values="base_uri EQ ..."`) in `security_log_0.txt` in addition
to `sys_update_xml` and `sys_update_version`. Inbound calls (requiring
`X-UserToken` when authenticated via session cookie) log `syslog_transaction`
(`type=rest`, custom endpoint URL). Testing legacy scripted processors
(`POST /api/now/table/sys_processor`) returned `HTTP 403` even as `admin` on
Brazil, confirming custom legacy processor creation is blocked on current
releases.

#### Detection Data Model

![DDM for TRR6AEB22.SNOW.F](ddms/trr6aeb22_snow_f.png)

The DDM reflects dual authoring observability (`sys_update_xml`,
`sys_update_version`, and `security_log_0.txt` `GLIDE_RECORD_ACCESS`) plus
inbound REST transaction logging on the custom route. Source JSON:
[`trr6aeb22_snow_f.json`][ddm-f].

### Procedure G: Server-Side UI Action Execution (`TRR6AEB22.SNOW.G`)

An `admin` (or delegated `ui_action_admin`) creates or modifies a server-side
UI Action (`sys_ui_action`, `client=false`) bound to a table form or list.
Clicking the button or submitting `POST /{table}.do` with `sys_action`,
`sys_action_id`, and `sysparm_ck` executes the server-side `script` field in
the submitting user's session context.

Empirical validation on `incident` confirmed that authoring writes
`sys_update_xml` (`type=UI Action`) and `sys_update_version`, while invocation
logs a `syslog_transaction` row with `type=form`, `http_response_code=302`, and
both `sys_action` and `sys_action_id` preserved in `url` on tables not listed
in `glide.parameter.dump.table_denylist`.

#### Detection Data Model

![DDM for TRR6AEB22.SNOW.G](ddms/trr6aeb22_snow_g.png)

The DDM captures UI Action persistence and the Classic UI form-submission
chokepoint in `syslog_transaction` (`type=form`). Source JSON:
[`trr6aeb22_snow_g.json`][ddm-g].

### Procedure H: Service Portal Widget Server Script Execution (`TRR6AEB22.SNOW.H`)

An `admin` or delegated `sp_admin` creates or modifies a Service Portal widget
(`sp_widget`) containing server-side JavaScript (`script` field) and triggers
it via `POST /api/now/sp/widget/{sys_id}?portal_id={portal_id}` (or by loading
a portal page embedding the widget). Widgets marked `public=true` also accept
unauthenticated `guest` requests, as noted in [`TRR013EE1`][trr-t1213]
(Procedure E).

Empirical validation on Brazil confirmed that invoking a non-public widget
requires `POST` with a session cookie, `X-UserToken`, and `portal_id`
(`GET` returns `HTTP 405`; `x-sn-apikey` returned an empty `{"result": {}}`).
Authoring writes `sys_update_xml` (`type=Widget`) and `sys_update_version`
(plus `sys_audit_delete` upon deletion), while invocation logs
`syslog_transaction` (`type=rest`, preserving `portal_id` in `url`).

#### Detection Data Model

![DDM for TRR6AEB22.SNOW.H](ddms/trr6aeb22_snow_h.png)

The DDM shows widget authoring in `sys_update_xml` / `sys_update_version` and
execution dispatch in `syslog_transaction` (`/api/now/sp/widget/*`). Source
JSON: [`trr6aeb22_snow_h.json`][ddm-h].

### Procedure I: Workflow Studio Script Step Execution (`TRR6AEB22.SNOW.I`)

An operator holding the delegated `action_designer` role (highlighted in
[MDSec's ServiceNow research][mdsec-snow]) or `admin` authors a custom Action
(`sys_hub_action_type_definition`) containing a Script Step in Workflow Studio
/ Flow Designer and invokes it via **Test** or a triggering flow.

Empirical validation on Brazil confirmed that the Script Step executes under
the **`system`** user context even when triggered interactively by a named
user. Native telemetry includes `sys_update_xml` and `sys_update_version`
(preserving the Script Step code inside the serialized XML `payload`),
`syslog_transaction` (`type=rest`,
`POST /api/now/processflow/action/action_types/{id}/test`), and
**`sys_flow_context`** (`name`, `state=COMPLETE`, `sys_created_by`). Under the
default `com.glide.hub.flow_engine.log_level=WARN`, `sys_flow_log` records no
entries.

#### Detection Data Model

![DDM for TRR6AEB22.SNOW.I](ddms/trr6aeb22_snow_i.png)

The DDM captures Action authoring (`sys_update_xml`/`sys_update_version`),
Workflow Studio test dispatch (`syslog_transaction`), and Flow Engine execution
tracking in `sys_flow_context`. Source JSON: [`trr6aeb22_snow_i.json`][ddm-i].

### Procedure J: Event-Driven Script Action Execution (`TRR6AEB22.SNOW.J`)

An `admin` creates a Script Action (`sysevent_script_action`) bound to a
registered platform event (`sysevent_register`) or an existing system event
(such as `login`). Whenever a matching event with a valid `instance` record
`sys_id` is queued into `sysevent`, ServiceNow's asynchronous event processor
executes the handler script under the **`system`** user context. Inbound Email
Actions (`sysevent_in_email_action`) follow the same asynchronous event-queue
pattern for inbound mail triggers.

Empirical testing on Brazil showed three distinct telemetry artifacts:
`sys_update_xml` (`type=Script Action`) and `sys_update_version` on definition,
**`security_log_0.txt` `GLIDE_RECORD_ACCESS`** (`table=sysevent_script_action`,
`db_operation=insert`, `watched_field_values="name EQ ... event_name EQ ..."`),
and the queued `sysevent` record transitioning to `state=processed`.

#### Detection Data Model

![DDM for TRR6AEB22.SNOW.J](ddms/trr6aeb22_snow_j.png)

The DDM illustrates Script Action persistence (including `SECLOG`
`GLIDE_RECORD_ACCESS`), event dispatch in `sysevent`, and unlogged asynchronous
handler execution. Source JSON: [`trr6aeb22_snow_j.json`][ddm-j].

### Procedure K: Import Set Transform Map Script Execution (`TRR6AEB22.SNOW.K`)

An operator holding the delegated `import_admin` or `import_transformer` role
(or `admin`) creates or modifies a Table Transform Map (`sys_transform_map`
with `run_script=true`, or child `sys_transform_script` records) targeting a
staging table extending `sys_import_set_row`. Posting a row to
`POST /api/now/import/{staging_table}` (or running a scheduled Data Source
import) invokes `transformRow(source, target, map, log)` server-side during row
transformation—even when the script sets `ignore=true` so no target records are
created.

Empirical testing on Brazil confirmed `sys_update_xml`
(`type=Table Transform Map`) and `sys_update_version` on authoring,
`syslog_transaction` (`type=rest`, `url=/api/now/import/{staging_table}?`), and
dedicated Import Set execution records in **`sys_import_set`**
(`mode=synchronous`, `table_name`) and **`sys_import_set_run`**.

#### Detection Data Model

![DDM for TRR6AEB22.SNOW.K](ddms/trr6aeb22_snow_k.png)

The DDM maps Transform Map authoring, staging-table ingestion, and synchronous
execution logging across `sys_import_set` and `sys_import_set_run`. Source
JSON: [`trr6aeb22_snow_k.json`][ddm-k].

### Procedure L: Service Catalog and User Criteria Script Execution (`TRR6AEB22.SNOW.L`)

An operator holding the delegated `catalog_admin` or `user_criteria_admin` role
(highlighted in [MDSec's ServiceNow research][mdsec-snow]) or `admin` authors
server-side JavaScript inside Service Catalog metadata:

1. **Advanced User Criteria (`user_criteria`, `advanced=true`)**: Attached to a
   catalog item (`sc_cat_item_user_criteria_mtom`) or Knowledge Base; executes
   implicitly in the requesting user's context whenever entitlement is checked
   (for example, `GET /api/sn_sc/servicecatalog/items/{id}`).
2. **Record Producer (`sc_cat_item_producer`)**: Executes server-side upon
   submission via
   `POST /api/sn_sc/servicecatalog/items/{id}/submit_producer` (even when the
   script calls `current.setAbortAction(true)` so zero target records are
   inserted).

Empirical validation on Brazil confirmed both variants write `sys_update_xml`
and `sys_update_version` on authoring (plus `sys_audit_delete` upon Record
Producer deletion) and log inbound trigger requests in `syslog_transaction`
(`type=rest`, `/api/sn_sc/servicecatalog/items/*`), with no execution-specific
log table.

#### Detection Data Model

![DDM for TRR6AEB22.SNOW.L](ddms/trr6aeb22_snow_l.png)

The DDM models delegated catalog/criteria script persistence and Service
Catalog REST invocation alongside unlogged server-script evaluation. Source
JSON: [`trr6aeb22_snow_l.json`][ddm-l].

### Procedure M: Sandboxed Query and Dynamic Filter Expression Evaluation (`TRR6AEB22.SNOW.M`)

A low-privilege authenticated user (such as `itil` or `report_user`) triggers
server-side JavaScript evaluation inside ServiceNow's query condition engine
(`QueryConditionValue.eval`) through two mechanisms governed by
`com.glide.script.fencing.sandbox.KittyScriptEvaluator` (`rhino.sandbox`):

1. **Inline `javascript:` encoded queries**: Submitting
   `sysparm_query=<field>=javascript:<expr>` via REST Table API, UI list views,
   or `sys_report.filter`. Single expressions such as `gs.getUserName()` or
   `new <SandboxCallableSI>().method()` execute in the caller's context.
2. **Dynamic Filter Options (`sys_filter_option_dynamic`)**: An `admin` defines
   a reusable single-expression filter invoked by any user via
   `<field>DYNAMIC<sys_id>`.

Empirical validation on Brazil revealed three critical behaviors: (1) valid
expressions execute silently and **`glide.security.sandbox_no_logging=true`**
suppresses `gs.info()` even inside a `sandbox_callable=true` Script Include;
(2) `syslog_transaction.url` preserves `javascript:` on non-denylisted tables
(`incident`) but **strips** it on tables in
`glide.parameter.dump.table_denylist` (`kb_knowledge`, `sys_user`); and (3)
multi-statement or non-allowlisted expressions (in either inline queries or
Dynamic Filter Options) are blocked by `KittyScriptEvaluator`, emitting records
to **`sys_gs_incompatible_scripts`** (`normalized_script`,
`scope=rhino.sandbox`, `pagetitle`, `sys_created_by`) and `syslog`
(`source=com.glide.ui.ServletErrorListener`).

#### Detection Data Model

![DDM for TRR6AEB22.SNOW.M](ddms/trr6aeb22_snow_m.png)

The DDM depicts query submission in `syslog_transaction`, conditional
`KittyScriptEvaluator` rejection logging in `sys_gs_incompatible_scripts` and
`syslog`, and silent execution of allowed sandbox expressions. Source JSON:
[`trr6aeb22_snow_m.json`][ddm-m].

### Telemetry Coverage Summary

The table below summarizes which native ServiceNow database tables and per-node
security logs emit records for each canonical procedure under default Brazil
logging settings (`Yes` = recorded, `Conditional` = depends on inputs, table
denylist, or errors, `No` = no entries observed; `sys_audit` omits initial
inserts across all script tables and logs only `DELETED` on cleanup):

| Procedure | `syslog_transaction` | `sys_update_xml` / `sys_update_version` | `syslog` | Dedicated Execution Table | `security_log_0.txt` (`SECLOG`) |
| --- | --- | --- | --- | --- | --- |
| A: Background Script | Yes (`type=other`, script in `url`) | No | Yes (`ScriptBackgroundCheck`) | `sys_script_execution_history` | Yes (`BACKGROUND_SCRIPT_EXECUTION`) |
| B: Fix Script | CRUD only (`/xmlhttp.do` omitted) | Yes (`Fix Script`) | Explicit `gs.info()` only | `sys_progress_worker` | No |
| C: System Scheduler | CRUD only (worker omitted) | No | Explicit `gs.info()` only | `sys_trigger` (transient on Run Once) | No |
| D: Business Rule | CRUD + trigger table op | Yes (`Business Rule`) | Explicit `gs.info()` only | No | No |
| E: Script Include / GlideAjax | CRUD only (`/xmlhttp.do` omitted) | Yes (`Script Include`) | Explicit `gs.info()` only | No | Delete cascade only (`oauth_entity`) |
| F: Scripted REST API | Yes (`type=rest`, custom URI) | Yes (`Scripted REST API`) | Explicit `gs.info()` only | No | Yes (`GLIDE_RECORD_ACCESS` on `sys_ws_definition`) |
| G: UI Action | Yes (`type=form`, `sys_action` in `url`) | Yes (`UI Action`) | Explicit `gs.info()` only | No | No |
| H: Service Portal Widget | Yes (`type=rest`, `portal_id` kept) | Yes (`Widget`) | Explicit `gs.info()` only | No | No |
| I: Workflow Studio Script Step | Yes (`type=rest`, `/processflow/.../test`) | Yes (`Action Type`) | Explicit `gs.info()` only | `sys_flow_context` (`sys_flow_log` off at `WARN`) | No |
| J: Event Script Action | CRUD only (worker omitted) | Yes (`Script Action`) | Explicit `gs.info()` only | `sysevent` (`state=processed`) | Yes (`GLIDE_RECORD_ACCESS` on `sysevent_script_action`) |
| K: Transform Map | Yes (`type=rest`, `/api/now/import/*`) | Yes (`Table Transform Map`) | Explicit `gs.info()` only | `sys_import_set` / `sys_import_set_run` | No |
| L: Catalog & User Criteria | Yes (`type=rest`, `/sn_sc/servicecatalog/*`) | Yes (`User Criteria` / `Record Producer`) | Explicit `gs.info()` only | No | No |
| M: Sandboxed Query / Dynamic Filter | Yes (params stripped if denylisted) | Conditional (`sys_filter_option_dynamic` only) | Conditional (`ServletErrorListener` on reject) | Conditional (`sys_gs_incompatible_scripts` on reject) | No |

## Available Emulation Tests

| ID | Link |
| --- | --- |
| TRR6AEB22.SNOW.A | [ART T1059.007][art-t1059-007] |
| TRR6AEB22.SNOW.B | [ART T1059.007][art-t1059-007] |
| TRR6AEB22.SNOW.C | [ART T1059.007][art-t1059-007] |
| TRR6AEB22.SNOW.D | [ART T1059.007][art-t1059-007] |
| TRR6AEB22.SNOW.E | [ART T1059.007][art-t1059-007] |
| TRR6AEB22.SNOW.F | [ART T1059.007][art-t1059-007] |
| TRR6AEB22.SNOW.G | [ART T1059.007][art-t1059-007] |
| TRR6AEB22.SNOW.H | [ART T1059.007][art-t1059-007] |
| TRR6AEB22.SNOW.I | [ART T1059.007][art-t1059-007] |
| TRR6AEB22.SNOW.J | [ART T1059.007][art-t1059-007] |
| TRR6AEB22.SNOW.K | [ART T1059.007][art-t1059-007] |
| TRR6AEB22.SNOW.L | [ART T1059.007][art-t1059-007] |
| TRR6AEB22.SNOW.M | [ART T1059.007][art-t1059-007] |

## References

- [MITRE ATT&CK T1059.007: Command and Scripting Interpreter:
  JavaScript][T1059.007]
- [Thriving Defense: Trusted Service Infrastructure (TSI)][tsi-ref]
- [MDSec: When it Snows it Pours - Anatomy of a ServiceNow Red Team][mdsec-snow]
- [ServiceNow Documentation: Scripts - Background][snow-bg-scripts]
- [ServiceNow Documentation: Fix Scripts][snow-fix-scripts]
- [ServiceNow Documentation: Scheduled Script Execution][snow-sched-scripts]
- [ServiceNow Documentation: Business Rules][snow-br]
- [ServiceNow Documentation: Script Includes and GlideAjax][snow-si]
- [ServiceNow Documentation: Scripted REST APIs][snow-sra]
- [ServiceNow Documentation: Flow Designer Script Step][snow-flow-script]
- [ServiceNow Documentation: Transform Map Scripts][snow-transform]
- [ServiceNow Documentation: Guarded Script Evaluator][snow-guarded]

[T1059.007]: https://attack.mitre.org/techniques/T1059/007/
[tsi-ref]: https://thrivingdefense.com/reference/Trusted-Service-Infrastructure-(TSI)
[mdsec-snow]: https://www.mdsec.co.uk/2023/12/when-it-snows-it-pours-anatomy-of-a-servicenow-red-team/
[snow-bg-scripts]: https://docs.servicenow.com/bundle/xanadu-application-development/page/script/general-scripting/concept/c_BackgroundScripts.html
[snow-fix-scripts]: https://docs.servicenow.com/bundle/xanadu-application-development/page/build/applications/concept/c_FixScripts.html
[snow-sched-scripts]: https://docs.servicenow.com/bundle/xanadu-platform-administration/page/administer/reference-pages/task/t_ScheduleAScriptExecution.html
[snow-br]: https://docs.servicenow.com/bundle/xanadu-application-development/page/script/business-rules/concept/c_BusinessRules.html
[snow-si]: https://docs.servicenow.com/bundle/xanadu-application-development/page/script/server-scripting/concept/c_ScriptIncludes.html
[snow-sra]: https://docs.servicenow.com/bundle/xanadu-api-reference/page/integrate/custom-web-services/concept/c_CustomWebServices.html
[snow-flow-script]: https://docs.servicenow.com/bundle/xanadu-build-workflows/page/administer/flow-designer/reference/script-step-action-designer.html
[snow-transform]: https://docs.servicenow.com/bundle/xanadu-integrate-applications/page/script/useful-scripts/reference/r_MapWithTransformationEventScripts.html
[snow-guarded]: https://docs.servicenow.com/bundle/xanadu-platform-security/page/administer/security/concept/script-sandbox-property.html
[art-t1059-007]: ../../../atomics/T1059.007/T1059.007.yaml
[snow-platform]: ../../../docs/platforms/servicenow.md
[snow-defensive]: ../../../controls/servicenow/DEFENSIVE_RECOMMENDATIONS.md
[snow-ingestion]: ../../../controls/servicenow/INGESTION.md
[trr-t1213]: ../../trr013ee1/snow/README.md
[ddm-a]: ddms/trr6aeb22_snow_a.json
[ddm-b]: ddms/trr6aeb22_snow_b.json
[ddm-c]: ddms/trr6aeb22_snow_c.json
[ddm-d]: ddms/trr6aeb22_snow_d.json
[ddm-e]: ddms/trr6aeb22_snow_e.json
[ddm-f]: ddms/trr6aeb22_snow_f.json
[ddm-g]: ddms/trr6aeb22_snow_g.json
[ddm-h]: ddms/trr6aeb22_snow_h.json
[ddm-i]: ddms/trr6aeb22_snow_i.json
[ddm-j]: ddms/trr6aeb22_snow_j.json
[ddm-k]: ddms/trr6aeb22_snow_k.json
[ddm-l]: ddms/trr6aeb22_snow_l.json
[ddm-m]: ddms/trr6aeb22_snow_m.json
