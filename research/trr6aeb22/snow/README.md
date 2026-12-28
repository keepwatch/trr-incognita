# Server-Side Script Execution (ServiceNow)

## Metadata

| Key | Value |
| --- | --- |
| ID | TRR6AEB22 |
| External IDs | [T1059.007] |
| Tactics | Execution |
| Platforms | ServiceNow |
| Contributors | Jordan Anderson (@keepwatch) |

### Scope Statement

This report documents the native platform mechanisms through which server-side
Glide JavaScript executes inside a ServiceNow instance's embedded Mozilla Rhino
JVM runtime, including ad-hoc administrative consoles, metadata-stored scripts,
system scheduler triggers, HTTP/AJAX/portal handlers, Flow Engine script steps,
event actions, import transforms, service catalog hooks, and sandboxed query
filters. It serves as the cross-cutting prerequisite TRR referenced by
downstream ServiceNow reports (such as [`TRR013EE1`][trr-t1213] Procedure J).

Client-side browser JavaScript (which runs in the user's browser rather than
the instance JVM) and unauthenticated sandbox-escape vulnerabilities are out of
scope.

Empirical observations in this report were validated against a ServiceNow
Brazil release instance (`glide-brazil-08-25-2026__patch2m-11-05-2026`) under
default instance logging settings.

## Technique Overview

ServiceNow is an enterprise [Trusted Service Infrastructure (TSI)][tsi-ref]
platform whose business logic, automation, portals, and integrations are built
on server-side JavaScript running inside a Mozilla Rhino engine embedded in the
instance JVM. Because server-side scripts interact directly with the database
via `GlideRecord` (which bypasses table and field ACLs; using ACL-enforcing
`GlideRecordSecure` is optional and up to the script author) and frequently
execute asynchronously under the `system` user, arbitrary server-side script
execution provides broad control over instance data, roles, and workflow
behavior.

As documented in red team research such as [MDSec's ServiceNow
study][mdsec-snow], server-side scripting is not limited to full `admin`
accounts. Delegated functional roles—including `action_designer`,
`catalog_admin`, `user_criteria_admin`, `import_admin`, `sp_admin`, and
`web_service_admin`—permit authoring server-side scripts within specific
subsystems that execute inside the platform JVM. Across ServiceNow's thirteen
distinct execution surfaces, authoring records, trigger endpoints, execution
identities, and native telemetry coverage vary substantially.

## Technical Background

Platform-wide architecture, `GlideRecord` vs. `GlideRecordSecure`, and
`glide.parameter.dump.table_denylist` behavior are maintained centrally in the
[ServiceNow platform reference][snow-platform],
[`DEFENSIVE_RECOMMENDATIONS.md`][snow-defensive], and
[`INGESTION.md`][snow-ingestion]. This section covers the core runtime and
logging concepts shared across the procedures below.

### How ServiceNow Executes Server-Side Scripts

Server-side JavaScript executes inside an embedded Mozilla Rhino runtime within
each instance node's JVM, in one of three contexts:

- **Global or application scope**: Full Glide APIs (such as `GlideRecord` and
  `GlideSystem`) run either synchronously under the invoking user's session or
  asynchronously under a configured `run_as` / `system` identity, depending on
  the execution surface.
- **Restricted sandbox**: Inline `javascript:` expressions inside query filters
  are evaluated inside a locked-down `rhino.sandbox` engine rather than full
  Glide scope (detailed in Procedure M).

### Script Storage Categories

How a script is stored determines whether ServiceNow keeps a versioned record
of its source code:

- **Unstored (ad-hoc)**: Executed immediately in memory with no database
  definition record (Procedure A).
- **Metadata-stored (`sys_metadata`)**: Most stored script records descend from
  `sys_metadata`, so inserts, updates, and deletes automatically write XML
  snapshots—including the verbatim script body—to `sys_update_xml` and
  `sys_update_version` (Procedures B and D–M). Deleting a record leaves its
  source preserved in `sys_update_version` and the overwritten `DELETE` row of
  `sys_update_xml`.
- **Operational scheduler queue**: Scheduled job tables (`sysauto_script` and
  `sys_trigger`) do not descend from `sys_metadata` and bypass both
  `sys_update_xml` and `sys_update_version` (Procedure C).

### Cross-Cutting Telemetry Characteristics

Under default ServiceNow Brazil logging settings, four platform-wide behaviors
apply across multiple procedures (specific per-procedure coverage is compared
in the [Overview and Telemetry Tables](#procedure-overview-and-telemetry-tables)
after Procedure M):

1. **Creation logging relies on update sets, not `sys_audit`**: Although
   `sys_dictionary` marks `audit=true` on several script tables, initial REST
   `POST` inserts wrote zero `sys_audit` rows; `sys_audit` logged only
   `DELETED` during cleanup.
2. **Execution logging is uneven**: Most stored-script triggers emit no
   script-specific execution log. A few surfaces write dedicated runtime tables
   (such as `sys_script_execution_history`, `sys_progress_worker`,
   `sys_flow_context`, or `sys_import_set_run`), while others run silently.
3. **Some HTTP and async triggers omit `syslog_transaction`**: Requests to
   `/xmlhttp.do` (requiring `X-UserToken`) and asynchronous background workers
   write zero `syslog_transaction` rows.
4. **Selective `security_log_0.txt` (`SECLOG`) coverage**: Per-node
   `security_log_0.txt` (streamed via Log Export Service) logs only select
   events—such as ad-hoc background script execution and `GLIDE_RECORD_ACCESS`
   on a few specific tables—rather than all script authoring or execution.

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

The DDM maps synchronous submission and execution across each source:
`syslog_transaction` (`type`, `url`), `syslog` (`source`), and
`security_log_0.txt` (`event`) on submission, followed by
`sys_script_execution_history` (`executed_by`, `script`, `result`) from the
Rhino engine executing within the selected `sys_scope`. Source JSON:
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

The DDM starts with creating or updating the `sys_script_fix` record
(captured in `syslog_transaction` for REST/UI CRUD, plus `sys_update_xml` and
`sys_update_version`), followed by the unlogged `/xmlhttp.do` processor
invocation and the resulting `sys_progress_worker` record. Source JSON:
[`trr6aeb22_snow_b.json`][ddm-b].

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
omitted) and no stored copy of the executed script. For optional custom
Business Rule logging to mitigate this gap, see
[`DEFENSIVE_RECOMMENDATIONS.md`][snow-defensive-sched].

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
`before query` rule—ServiceNow's Object-Relational Mapping (ORM) layer
(powered by `GlideRecord`) executes the script synchronously in the triggering
caller's context (or asynchronously for `async` rules).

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
`oauth_entity` in `security_log_0.txt`. Script Includes flagged
`sandbox_callable=true` instead of `client_callable=true` are invoked through
Procedure M's query evaluator rather than `/xmlhttp.do`, and likewise emit no
invocation-specific execution telemetry.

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
(`QueryConditionValue.eval`). Both paths are gated by the **Guarded Script
Evaluator** (`com.glide.script.fencing.sandbox.KittyScriptEvaluator`), which
runs expressions inside a locked-down `rhino.sandbox` scope to block
multi-statement code and non-allowlisted APIs:

1. **Inline `javascript:` encoded queries**: Submitting
   `sysparm_query=<field>=javascript:<expr>` via REST Table API, UI list views,
   or `sys_report.filter`. Single expressions such as `gs.getUserName()` or
   `new <SandboxCallableSI>().method()` execute in the caller's context.
2. **Dynamic Filter Options (`sys_filter_option_dynamic`)**: An `admin` defines
   a reusable single-expression filter invoked by any user via
   `<field>DYNAMIC<sys_id>`.

Why Guarded Script Evaluator matters for telemetry is its asymmetric logging:

- **Allowed expressions run silently**: Valid single expressions and
  `sandbox_callable=true` Script Includes succeed without writing to `syslog`
  or `sys_gs_incompatible_scripts` (`glide.security.sandbox_no_logging=true`
  suppresses even explicit `gs.info()` calls).
- **Query-string redaction depends on the target table**:
  `syslog_transaction.url` preserves `javascript:` on non-denylisted tables
  (`incident`) but **strips** it on tables in
  `glide.parameter.dump.table_denylist` (`kb_knowledge`, `sys_user`).
- **Rejected expressions are logged**: Multi-statement or non-allowlisted
  expressions (in either inline queries or Dynamic Filter Options) are blocked
  by `KittyScriptEvaluator` and recorded in **`sys_gs_incompatible_scripts`**
  (`normalized_script`, `scope=rhino.sandbox`, `pagetitle`, `sys_created_by`)
  and `syslog` (`source=com.glide.ui.ServletErrorListener`).
- **Overlap with Procedure E (`sandbox_callable=true` Script Includes)**:
  Authoring or enabling a `sandbox_callable=true` Script Include writes the
  same metadata trail as Procedure E (`sys_update_xml` with
  `type=Script Include`, `sys_update_version`, and the CRUD
  `syslog_transaction`). However, **invoking** it through Procedure M bypasses
  `/xmlhttp.do` and leaves **no invocation-specific execution telemetry**:
  `syslog` and `sys_gs_incompatible_scripts` remain empty (even explicit
  `gs.info()` calls are suppressed), and any internal `GlideRecord` query emits
  no native read telemetry (see [`TRR013EE1`][trr-t1213] Procedure J), leaving
  only the query request in `syslog_transaction` if the target table is not in
  `glide.parameter.dump.table_denylist`.

#### Detection Data Model

![DDM for TRR6AEB22.SNOW.M](ddms/trr6aeb22_snow_m.png)

The DDM depicts query submission in `syslog_transaction`, conditional
`KittyScriptEvaluator` rejection logging in `sys_gs_incompatible_scripts` and
`syslog`, and silent execution of allowed sandbox expressions. Source JSON:
[`trr6aeb22_snow_m.json`][ddm-m].

### Procedure Overview and Telemetry Tables

#### Execution Context, Authoring Roles, and Captured Artifacts

The table below compares each procedure's required authoring role, execution
identity, whether native telemetry captures **creation**, **execution**, or
**both**, and what script artifacts are recorded by default on Brazil
(`syslog_transaction` omits JSON/XML POST bodies, so it records script code
only when passed as URL/form parameters in Procedures A and M):

| Procedure | Authoring Role | Execution Context | Telemetry Phase | Script Contents Recorded? | Script Name / ID Recorded? | Timestamps Recorded? |
| --- | --- | --- | --- | --- | --- | --- |
| A: Background Script | `admin` (UI session) | Submitting user | Execute only (not persisted) | Yes (`syslog_transaction.url`, `syslog`, `sys_script_execution_history`) | N/A (unnamed ad-hoc) | Execution (`sys_created_on` across all 4 logs) |
| B: Fix Script | `admin` | Submitting user | Both (partial exec) | Yes (authoring: `sys_update_xml` / `sys_update_version`) | Yes (`sys_update_xml.name`; `sys_progress_worker.name`) | Creation + Execution (`sys_update_version`, `sys_progress_worker`) |
| C: System Scheduler | `admin` | `run_as` / creator (`sysauto_script`); `system` (`sys_trigger`) | Create only (weak) | No (bypasses update sets; POST body omitted; Run Once self-deletes) | Transient (`sys_trigger` only until self-delete) | Creation only (`syslog_transaction` CRUD) |
| D: Business Rule | `admin` (or scoped dev) | Triggering caller (`async` deferred) | Create only | Yes (authoring: `sys_update_xml` / `sys_update_version`) | Yes (`sys_update_xml.name`) | Creation only (trigger txn hides rule name) |
| E: Script Include / GlideAjax | `admin` | Calling user | Create only | Yes (authoring: `sys_update_xml` / `sys_update_version`) | Yes (`sys_update_xml.name`) | Creation only (`/xmlhttp.do` omitted) |
| F: Scripted REST API | `admin` or `web_service_admin` | Calling user (or `guest` if public) | Both (route-level exec) | Yes (authoring: `sys_update_xml` / `sys_update_version`) | Yes (`sys_update_xml.name`; custom URI in `syslog_transaction`) | Creation + Request (`sys_update_version`, `syslog_transaction`) |
| G: UI Action | `admin` or `ui_action_admin` | Submitting user | Both (form-level exec) | Yes (authoring: `sys_update_xml` / `sys_update_version`) | Yes (`sys_update_xml.name`; `sys_action` / `sys_action_id` if not denylisted) | Creation + Request (`sys_update_version`, `syslog_transaction`) |
| H: Service Portal Widget | `admin` or `sp_admin` | Calling user (or `guest` if public) | Both (API-level exec) | Yes (authoring: `sys_update_xml` / `sys_update_version`) | Yes (`sys_update_xml.name`; widget `sys_id` in `syslog_transaction`) | Creation + Request (`sys_update_version`, `syslog_transaction`) |
| I: Workflow Studio Script Step | `admin` or `action_designer` | `system` | Both | Yes (authoring: `sys_update_xml` / `sys_update_version` XML) | Yes (`sys_update_xml.name`, `sys_flow_context.name`) | Creation + Execution (`sys_update_version`, `sys_flow_context`) |
| J: Event Script Action | `admin` | `system` | Both (event-queue exec) | Yes (authoring: `sys_update_xml` / `sys_update_version`) | Yes (`sys_update_xml.name`, `SECLOG` `watched_field_values`; event in `sysevent`) | Creation + Event dispatch (`sys_update_version`, `sysevent`) |
| K: Transform Map | `admin`, `import_admin`, or `import_transformer` | Triggering user / import job | Both | Yes (authoring: `sys_update_xml` / `sys_update_version`) | Yes (`sys_update_xml.name`; staging table in `sys_import_set`) | Creation + Execution (`sys_update_version`, `sys_import_set_run`) |
| L: Catalog & User Criteria | `admin`, `catalog_admin`, or `user_criteria_admin` | Calling user | Both (API-level exec) | Yes (authoring: `sys_update_xml` / `sys_update_version`) | Yes (`sys_update_xml.name`; catalog item `sys_id` in `syslog_transaction`) | Creation + Request (`sys_update_version`, `syslog_transaction`) |
| M: Sandboxed Query / Dynamic Filter | Low-priv (`itil` / `report_user`) inline; `admin` for Dynamic Filter | Calling user | Execute (inline); Both (Dynamic Filter) | Conditional (`url` if not denylisted; `sys_gs_incompatible_scripts` on reject; Dynamic Filter XML) | Conditional (`DYNAMIC{id}` in `url` if not denylisted; `sys_update_xml.name`) | Request + Rejection (`syslog_transaction`, `sys_gs_incompatible_scripts`) |

#### Telemetry Coverage Summary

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
[snow-defensive-sched]: ../../../controls/servicenow/DEFENSIVE_RECOMMENDATIONS.md#e-closing-the-system-scheduler-logging-gap-trr6aeb22snowc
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
