# Stage 1 Background Research: TRR6AEB22 — Server-Side Script Execution (ServiceNow)

- **Local ID**: `TRR6AEB22`
- **External ID**: `T1059.007` (MITRE ATT&CK Enterprise — Execution: Command and Scripting Interpreter: JavaScript)
- **Product / Platform**: ServiceNow (`snow`)
- **Stage**: Stage 1 (`hypothesized`) — claims marked `[?]` require empirical verification in an authorized ServiceNow test instance (e.g., Personal Developer Instance / PDI).

---

## 1. Prior Art & Framework Context

### MITRE ATT&CK (`T1059.007`)
- **Source**: MITRE ATT&CK — *Command and Scripting Interpreter: JavaScript (T1059.007)* (`https://attack.mitre.org/techniques/T1059/007/`)
- **Tactic**: Execution
- **Summary**: `T1059.007` covers execution of JavaScript outside the classic browser context, including server-side and SaaS scripting runtimes. On ServiceNow, administrators, developers, and delegated role holders author and execute server-side JavaScript inside the platform's embedded Mozilla Rhino / Java JVM engine using Glide APIs (`GlideRecord`, `GlideSystem`, `GlideEvaluator`). Because server-side scripts execute directly against the instance database and platform APIs—often bypassing table ACLs via `GlideRecord` or running asynchronously as the `system` user—ServiceNow server-side JavaScript maps cleanly to `T1059.007` on `saas`.

### Trusted Service Infrastructure (TSI) TRR Methodology & Prerequisite Reuse
- **Source**: Andrew VanVleet (Thriving Defense) — *Writing TRRs for TSI* (`https://thrivingdefense.com/methodology/Writing-TRRs-for-TSI`)
- **Cross-cutting prerequisite design**: Per `docs/TRR-STYLE-GUIDE.md §3`, a broad execution capability reused across multiple downstream techniques should be documented once in a dedicated TRR rather than re-enumerated inside every downstream report. `TRR6AEB22` serves as that reusable prerequisite TRR for:
  - `TRR013EE1.SNOW.J` (`T1213` — Data from Information Repositories: server-side `GlideRecord` table extraction)
  - Future / cross-branch ServiceNow TRRs (e.g., `T1552` credential access, `T1098` account/role manipulation, `T1053` scheduled task/job persistence, `T1546` event-triggered execution, and `TRR8C35E7.SNOW.B` referenced in `docs/TODO.md`).

### Red Team & Security Research on ServiceNow
- **Source**: MDSec — *When it Snows it Pours – Anatomy of a ServiceNow Red Team* (`https://www.mdsec.co.uk/2023/12/when-it-snows-it-pours-anatomy-of-a-servicenow-red-team/`)
  - Documents chaining legitimate ServiceNow delegated scripting roles into full administrative control without software exploits:
    - `catalog_admin` authoring server-side scripts in Service Catalog / User Criteria (`user_criteria`, `sc_cat_item`) to pivot toward `user_criteria_admin` and `action_designer`.
    - `action_designer` authoring Workflow Studio / Flow Designer custom Actions with a **system-context Script Step** that inserts `admin` into `sys_user_has_role`.
    - Abusing data imports (`sys_transform_map` with `run_script=true`) to execute server-side scripts via integration/machine identities.
    - Persistent Business Rules (`sys_script`) to recreate deleted backdoor accounts and targeting log/history tables for cleanup.
- **Source**: ServiceNow Script Sandbox, Guarded Script Evaluator & `javascript:` Filter Research
  - **ServiceNow Docs**: *Script sandbox property*, *Guarded Script Evaluator*, and *Encoded Query Strings* (`javascript:` prefix evaluation).
  - **Public Vulnerability Research**: Analyses of unauthenticated/low-privilege `javascript:` filter injection and Rhino sandbox escapes (e.g., Searchlight Cyber / ProjectDiscovery write-ups covering `GlideEvaluator.evaluateString()` and `sysparm_query` `javascript:` sinks such as CVE-2026-6875) demonstrate why dynamic `javascript:` query-filter evaluation is a recurring server-side execution surface. *Note: 0-day/n-day JVM sandbox-escape exploit chains are out of scope for `TRR6AEB22`; this TRR focuses on native authorized and delegated execution surfaces plus Guarded Script Evaluator telemetry.*

---

## 2. ServiceNow Server-Side JavaScript Runtime & Architecture

ServiceNow executes server-side JavaScript inside a **Mozilla Rhino** engine embedded within each node's Java JVM (see [`docs/platforms/servicenow.md`](../../../../docs/platforms/servicenow.md) for general platform architecture). Key architectural primitives:

1. **Execution Contexts & Evaluators**:
   - **Global Scope**: Broad access to platform classes, `GlideRecord`, `GlideSystem` (`gs`), `GlideEvaluator`, and `ScheduleOnce`.
   - **Application Scope (Scoped Apps)**: Restricted API surface mediated by cross-scope access privileges (`sys_scope_privilege`) and `GlideScopedEvaluator`.
   - **Script Sandbox & Guarded Script Evaluator**: Restricted runtime used for inline `javascript:` expressions in encoded queries (`sysparm_query`), report filters (`sys_report.filter`), and untrusted contexts. Restricts `eval()`, `Function`, multi-statement blocks, loops, and mutating GlideRecord calls; Guarded Script enforcement rejects non-allowlisted patterns `[?]`.
2. **Core Server-Side APIs & Security Impact**:
   - **`GlideRecord` vs. `GlideRecordSecure`**: `GlideRecord` bypasses table and field ACLs (`sys_security_acl`) and Knowledge User Criteria; `GlideRecordSecure` enforces caller ACLs.
   - **`GlideSystem` (`gs`)**: Logging (`gs.info`, `gs.warn`, `gs.error`), user context (`gs.getUserName`, `gs.getUserID`), event queueing (`gs.eventQueue`).
   - **`ScheduleOnce` / `sys_trigger`**: Programmatic scheduling of asynchronous server-side script execution under system worker threads.
3. **Architectural Surface Taxonomy**:
   - **Immediate ad-hoc execution** (no `sys_metadata` record): `POST /sys.scripts.do` (Background Scripts).
   - **`sys_metadata`-backed stored script records**:
     - `sys_script_fix` (Fix Scripts)
     - `sysauto_script` (Scheduled Script Executions)
     - `sys_script` (Business Rules)
     - `sys_script_include` (Script Includes / `AbstractAjaxProcessor` GlideAjax)
     - `sys_ws_operation` / `sys_ws_definition` (Scripted REST APIs)
     - `sys_processor` (Legacy Scripted Processors — verify availability/deprecation on Brazil `[?]`)
     - `sys_ui_action` (Server-side UI Actions)
     - `sp_widget` (Service Portal Widget server scripts)
     - `sys_hub_action_type_definition` / `sys_hub_step_instance` (Flow Designer / Workflow Studio Script Steps)
     - `sysevent_script_action` (Script Actions) & `sysevent_in_email_action` (Inbound Email Actions)
     - `sys_transform_map` / `sys_transform_script` (Import Set Transform Map scripts)
     - `user_criteria` (Advanced User Criteria) & `sc_cat_item_producer` (Service Catalog Record Producers)
     - `sys_filter_option_dynamic` (Dynamic Filter Options)
   - **Operational runtime scheduler queue** (not `sys_metadata`): `sys_trigger` (Run Once / scheduled jobs; hypothesized to bypass `sys_update_xml` and `sys_update_version` and self-delete on completion `[?]`).
   - **Inline `javascript:` expression evaluator**: `sysparm_query` across REST/UI/Report endpoints and `sys_report.filter`.
4. **Delegated Non-Admin Roles vs. `admin` / `security_admin`**:
   - Full `admin` (and `security_admin` where elevated) can access most script surfaces; non-admin delegated roles expose targeted server-side script authoring:
     - `action_designer` — Workflow Studio / Flow Designer Script Steps (runnable as System User `[?]`)
     - `catalog_admin` / `user_criteria_admin` — Service Catalog items, Record Producers, and advanced User Criteria scripts
     - `import_admin` / `import_transformer` — Import Set Transform Map scripts (`run_script=true`)
     - `sp_admin` — Service Portal widgets (`sp_widget`, optionally `public=true`)
     - `web_service_admin` — Scripted REST APIs (`sys_ws_definition` / `sys_ws_operation`)
     - `ui_action_admin` — UI Actions (`sys_ui_action`) `[?]`
5. **Delivery vs. Execution Distinction & Edge-Case Hooks**:
   - **Update Sets (`sys_remote_update_set` / `sys_update_xml`)**: Deployment/transport mechanism for moving `sys_metadata` script records between instances rather than an independent execution engine (excluded as a standalone candidate; tracked as a telemetry source).
   - **Additional edge-case script fields** (noted for completeness, not separate primary candidates unless empirical gaps emerge): `sys_security_acl.script` (scripted ACLs), `sys_dictionary.calculation` (calculated fields), and legacy Workflow (`wf_activity` / `wf_version`).

---

## 3. Native ServiceNow Telemetry Surfaces (Verified Baseline vs. `[?]` Hypotheses)

Baseline facts verified on ServiceNow Brazil during `TRR013EE1` are marked *(verified on Brazil)*; unverified behaviors for script-execution surfaces are tagged `[?]`.

| Telemetry Source | Table / Stream | Coverage for Server-Side Script Execution | Known Caveats & Blind Spots |
| --- | --- | --- | --- |
| **Background Script History** | `sys_script_execution_history` | Records `executed_by`, verbatim `script`, `result`, and linked `transaction` for `/sys.scripts.do` *(verified on Brazil)*. | Unclear whether Fix Scripts (`sys_script_fix`) or any other surface writes here `[?]`. |
| **System Logs** | `syslog` | Records `source=ScriptBackgroundCheck` with verbatim script for `/sys.scripts.do` *(verified on Brazil)*; also records explicit `gs.info()`/`gs.warn()`/`gs.error()` output. | No native script-execution audit line for Business Rules, Script Includes, Scheduled Jobs, etc. unless scripts log explicitly `[?]`. Unclear if Guarded Script / ScriptSandbox denials emit `syslog` rows `[?]`. |
| **Transaction Logs** | `syslog_transaction` | Captures inbound HTTP triggers (`type=other\|rest\|form\|xmlhttp\|scheduler`), `url`, `sys_created_by`, `remote_ip`, `session`, `output_length`. Verified for `/sys.scripts.do` (`type=other`, full script in `url`). | Strips query strings for tables in `glide.parameter.dump.table_denylist` (155 tables on Brazil, inherited down hierarchies); omits JSON/XML POST bodies; **records `http_response_code=200` on Table API `HTTP 403` denials (`output_length=0`)** *(verified on Brazil)*. Scheduler/async worker transaction visibility unclear `[?]`. |
| **Update Sets / Customer Updates** | `sys_update_xml` | Hypothesized primary metadata change trail capturing XML payloads (including `script` body) for `sys_metadata`-backed script records `[?]`. | Verify whether REST Table API inserts trigger `sys_update_xml` identically to UI saves, and confirm whether `sysauto_script` / `sys_trigger` bypass it `[?]`. |
| **Update Versions** | `sys_update_version` | Hypothesized version-history snapshot trail for `sys_metadata` script definitions `[?]`. | Verify which script tables (`P2`–`P12`) create `sys_update_version` rows on insert/update `[?]`. |
| **Field Audit Logs** | `sys_audit` / `sys_audit_delete` | Confirmed active for `sys_report` creation/deletion *(verified on Brazil)*. | System script tables (`sys_script`, `sys_script_include`, `sys_script_fix`, `sysauto_script`, etc.) are hypothesized **NOT audited by default** `[?]`. |
| **Scheduler & Progress Workers** | `sys_trigger` / `sys_execution_tracker` | `sys_trigger` queues scheduled jobs and Run Once scripts; `sys_execution_tracker` tracks foreground/background UI execution (e.g., Fix Scripts) `[?]`. | Run Once `sys_trigger` records are hypothesized to self-delete upon completion, erasing the script body from the table `[?]`. |
| **Flow Engine Context & Logs** | `sys_flow_context` / `sys_flow_log` | Runtime execution context and log table for Workflow Studio / Flow Designer custom Actions and Script Steps `[?]`. | Verbosity gated by `com.glide.hub.flow_engine.log_level`; verify default stock output `[?]`. |
| **System Event Queue** | `sysevent` | Dispatches asynchronous `sysevent_script_action` handlers (`name`, `parm1`, `parm2`, `user_name`) `[?]`. | Short table rotation; does not record the handler script body itself. |
| **Import Set Logs** | `sys_import_set` / `sys_import_set_run` | Tracks Import Set loads and Transform Map execution stats `[?]`. | Verify whether `sys_import_set_run` links to the Transform Map / triggering user without capturing inline script code `[?]`. |
| **Per-Node JVM Logs** | `security_log_0.txt`, `localhost_log.*.txt` | `security_log_0.txt` logs `BACKGROUND_SCRIPT_EXECUTION` and `PPROCESS_ACCESS_DENIED` *(verified on Brazil)*. | Not queryable DB tables (requires LES for SIEM ingestion). Check whether Guarded Script / sandbox rejections appear in `localhost_log` or `security_log_0.txt` `[?]`. |

---

## 4. Key References Collected

- MITRE ATT&CK `T1059.007` — *Command and Scripting Interpreter: JavaScript*: `https://attack.mitre.org/techniques/T1059/007/`
- Thriving Defense — *Writing TRRs for TSI*: `https://thrivingdefense.com/methodology/Writing-TRRs-for-TSI`
- MDSec — *When it Snows it Pours – Anatomy of a ServiceNow Red Team* (Dec 2023): `https://www.mdsec.co.uk/2023/12/when-it-snows-it-pours-anatomy-of-a-servicenow-red-team/`
- ServiceNow Platform Reference (`docs/platforms/servicenow.md`)
- ServiceNow Docs — *Scripts - Background*, *Fix Scripts*, *Scheduled Script Execution*, *Business Rules*, *Script Includes / GlideAjax*, *Scripted REST APIs*, *UI Actions*, *Service Portal Widgets*, *Flow Designer Script Steps*, *Script Actions*, *Transform Maps*, *User Criteria*, *Record Producers*, *Dynamic Filter Options*, *Guarded Script Evaluator*, *Script Sandbox*
- Searchlight Cyber / ProjectDiscovery — Public research on ServiceNow `javascript:` query filter evaluation and Guarded Script / sandbox escapes (e.g., CVE-2026-6875)
- Prior internal TRR: `TRR013EE1` (`research/trr013ee1/snow/README.md`) — empirically verified `/sys.scripts.do`, `syslog_transaction`, `syslog`, and `sys_script_execution_history` baseline on ServiceNow Brazil.
