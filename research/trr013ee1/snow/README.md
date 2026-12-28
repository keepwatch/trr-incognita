# Data from Information Repositories (ServiceNow)

## Metadata

| Key | Value |
| --- | --- |
| ID | TRR013EE1 |
| External IDs | [T1213] |
| Tactics | Collection |
| Platforms | ServiceNow |
| Contributors | Jordan Anderson (@keepwatch) |

### Scope Statement

This report covers the collection of structured table records and unstructured
file attachments from a ServiceNow instance through ServiceNow's native APIs,
legacy URL processors, Service Portal endpoints, SOAP web services, reporting
tables, and server-side scripting interfaces. Obtaining valid credentials or
hijacked browser session cookies, escalating privileges within ServiceNow,
extracting data from a MID Server host operating system, and transferring
collected data to external infrastructure outside ServiceNow are out of scope.

Empirical telemetry observations in this report were validated against a
ServiceNow Brazil release instance under default instance logging settings.

## Technique Overview

ServiceNow is a sprawling, deeply integrated [Trusted Service Infrastructure
(TSI)][tsi-ref] platform used by [approximately 85% of Fortune 500
companies][snow-about] to run core workflows across IT service management,
knowledge bases, human-resources case management, configuration management
databases (CMDB), security incident response, and custom enterprise apps. Its
breadth and administrative complexity concentrate vast institutional knowledge
inside a single SaaS control plane.

Adversaries target ServiceNow instances to steal and exfiltrate sensitive
enterprise data, often as a high-value objective that requires no endpoint or
workstation compromise—only a stolen browser session cookie, compromised
credentials, an API key, or a misconfigured public Service Portal widget. As
documented in ServiceNow architecture guides and red team research such as
[MDSec's ServiceNow study][mdsec-snow], adversaries querying ServiceNow tables
and attachments can harvest internal runbooks, network and architecture
diagrams, troubleshooting credentials pasted into tickets and work notes,
incident post-mortems, CMDB infrastructure inventories, employee PII and HR
case files, and uploaded policy or onboarding documents.

Because ServiceNow exposes these repositories through multiple distinct
interfaces—REST APIs, GraphQL, legacy URL export processors, Service Portal
widgets, Direct SOAP web services, reporting tables, and server-side
scripts—adversaries can traverse different authentication gates,
access-control layers, and logging pipelines, producing materially different
telemetry footprints across ServiceNow's native log tables. Because these same
interfaces serve routine business, portal, and integration workflows across the
platform, individual unauthorized read and download transactions are often
structurally indistinguishable from normal operational access.

## Technical Background

### Repository Data Architecture

ServiceNow stores enterprise data in relational tables keyed by 32-character
hexadecimal `sys_id` GUIDs (see the
[ServiceNow platform reference][snow-platform] for core architecture details):

- **Structured tables**: Knowledge articles (`kb_knowledge`), IT and security
  tickets (`incident`, `task`, `sc_req_item`, `sn_si_incident`), HR cases
  (`sn_hr_core_case`), user directories (`sys_user`), CMDB records (`cmdb_ci`),
  and platform properties (`sys_properties`).
- **Unstructured file attachments**: Uploaded files are split across two
  tables. `sys_attachment` stores file metadata (`file_name`, `content_type`,
  `size_bytes`, `table_name`, `table_sys_id`), while `sys_attachment_doc`
  stores the binary file contents as sequential 4 KB Base64-encoded chunks
  (`sys_attachment`, `position`, `data`).

### Authentication and Access Control Boundaries

ServiceNow enforces separate authorization layers depending on the interface
invoked:

- **Table and Field Access Control Lists (`sys_security_acl`)**: Evaluated for
  UI requests, REST Table API, Batch API, GraphQL, URL processors, and Direct
  SOAP web services. Server-side scripts query tables using `GlideRecord`
  (ServiceNow's server-side JavaScript ORM class), which runs in system context
  and bypasses ACL evaluation—widely used by backend automation (Business Rules,
  scheduled jobs, integrations) that must access records outside a caller's
  privileges. `GlideRecordSecure` is the ACL-enforcing subclass intended for
  user-facing server scripts (such as Service Portal widgets). See the
  [ServiceNow platform reference][snow-platform] for additional architecture
  context.
- **[REST API Access Policies][snow-api-policy] (`sys_api_access_policy`)**:
  Govern `/api/*` REST endpoints and bind Inbound Authentication Profiles.
  Token-based authentication (`x-sn-apikey`) cannot be attached to the Global
  REST API Policy; it must be bound per API using unversioned `api_path` values
  (for example, `now/table`, `now/batch`, `now/graphql`, `now/attachment`,
  `now/sp`). Legacy `*.do` processors and Direct SOAP endpoints reject
  `x-sn-apikey` and instead authenticate via browser session cookies, Basic
  Authentication, or WS-Security.
- **Service Portal widget visibility**: Widgets in `sp_widget` carry a `public`
  flag. Widgets marked `public=true` (such as `widget-simple-list`) accept
  unauthenticated requests as `guest` unless restricted by server-script logic
  or ACLs.

### Collection-Specific Telemetry Behavior

Platform-wide telemetry schemas, `glide.parameter.dump.table_denylist` anatomy,
opt-in JVM debug flags (`glide.rest.debug`, `glide.graphql.debug`,
`glide.sp.debug`), and SIEM ingestion guidance are maintained centrally in
[`DEFENSIVE_RECOMMENDATIONS.md`][snow-defensive],
[`INGESTION.md`][snow-ingestion], and the
[ServiceNow platform reference][snow-platform]. This report documents only
collection-specific telemetry behavior validated for `T1213`:

- **`syslog_transaction.type` discrimination**: Distinct collection interfaces
  emit distinct `type` values (`rest`, `batch_rest`, `json`, `export`, `soap`,
  `form`, `other`). Legacy `/sys_attachment.do` downloads omit
  `syslog_transaction` records altogether.
- **`sysevent` (`attachment.read`) asymmetry**: `sysevent` records
  `attachment.read` (`table`, `instance`, `parm1`, `parm2`, `user_name`) for
  legacy `/sys_attachment.do` downloads, but does not emit `attachment.read` for
  REST Attachment API (`/api/now/attachment/{id}/file`) or direct
  `sys_attachment_doc` Table API reads under default configuration.
- **Knowledge Management log bypass**: Direct Table API, Batch API, GraphQL,
  URL export processors, SOAP, and server-side `GlideRecord` scripts bypass
  `kb_use` and `ts_query_kb`.
- **Opt-in SOAP XML logging**: Enabling `glide.processor.debug.SOAPProcessor`
  (`true`) writes complete incoming SOAP XML envelopes to `syslog`
  (`source=SOAPProcessor`, `sys_created_by=<user>`).

### DDM Color Legend

All Detection Data Models in this report follow a consistent color convention:

- **Blue border, yellow fill**: Primary observable operation recorded in native
  ServiceNow telemetry.
- **Blue border, white fill**: Secondary or opt-in observable operation, policy
  boundary, or cross-TRR reference.
- **Grey border, grey fill**: Essential operation with a confirmed native
  observability gap under default configuration.
- **Black border, white fill**: Final collection outcome.

## Procedures

| ID | Title | Tactic |
| --- | --- | --- |
| TRR013EE1.SNOW.A | REST Table API Collection | Collection |
| TRR013EE1.SNOW.B | REST Batch API Encapsulated Collection | Collection |
| TRR013EE1.SNOW.C | GraphQL API Query Collection | Collection |
| TRR013EE1.SNOW.D | Direct URL Export Processor Collection | Collection |
| TRR013EE1.SNOW.E | Service Portal Page and Widget Collection | Collection |
| TRR013EE1.SNOW.F | Attachment REST API Download | Collection |
| TRR013EE1.SNOW.G | Legacy UI Attachment Processor Download | Collection |
| TRR013EE1.SNOW.H | Direct SOAP Web Service Collection | Collection |
| TRR013EE1.SNOW.I | Report Definition Staging and Extraction | Collection |
| TRR013EE1.SNOW.J | Server-Side Scripted Table Extraction | Collection |

### Procedure A: REST Table API Collection (`TRR013EE1.SNOW.A`)

An adversary with valid REST credentials (`x-sn-apikey`, OAuth token, Basic
Authentication, or session cookie) queries structured repository tables via
`GET /api/now/table/{table}` using pagination and filter parameters
(`sysparm_query`, `sysparm_fields`, `sysparm_limit`, `sysparm_offset`). Any
client tool (`curl`, Python, PowerShell, or custom scripts) calling this
endpoint follows the same procedure. Domain-specific REST read endpoints such
as `/api/now/v1/knowledge/search/facets` traverse the same `rest` transaction
logging path.

This procedure also encompasses direct attachment extraction via
`GET /api/now/table/sys_attachment_doc`. In validation on ServiceNow Brazil, an
account holding standard `itil` privileges successfully queried Base64-encoded
4 KB file chunks directly from `sys_attachment_doc` via the Table API,
reconstructing attachment binaries without calling `/api/now/attachment` or
`/sys_attachment.do` and without triggering `sysevent` (`attachment.read`).

Empirical validation confirmed that `syslog_transaction` logs `type=rest`,
`sys_created_by`, `remote_ip`, `output_length`, and
`url=/api/now/table/{table}`. Query-parameter visibility depends on
`glide.parameter.dump.table_denylist` (see
[`DEFENSIVE_RECOMMENDATIONS.md`][snow-defensive]): denylisted tables strip
`sysparm_query`, `sysparm_fields`, and target attachment `sys_id` values from
`url`, whereas non-denylisted tables preserve the full query string. To restrict
direct `sys_attachment_doc` Table API access by interactive roles, apply a
table-scoped REST API Access Policy or Read ACL—see
[`DEFENSIVE_RECOMMENDATIONS.md`][snow-defensive-attack-surface]. See the
Telemetry Coverage Summary table below for tables that omit these reads.

#### Detection Data Model

![DDM for TRR013EE1.SNOW.A](ddms/trr013ee1_snow_a.png)

The DDM highlights `syslog_transaction` (`type=rest`,
`url=/api/now/table/{table}`) as the sole native observable chokepoint, while
marking ACL evaluation and response payload delivery as having no native
telemetry. Source JSON: [`trr013ee1_snow_a.json`][ddm-a].

### Procedure B: REST Batch API Encapsulated Collection (`TRR013EE1.SNOW.B`)

An adversary submits a `POST /api/now/v1/batch` request containing a JSON
`rest_requests` array that wraps one or more `GET /api/now/table/{table}` (or
other REST) sub-requests inside the request body. When authorized against both
the Batch API policy (`api_path=now/batch`) and the inner REST API policy, the
platform executes each sub-request internally and returns all responses inside
`serviced_requests[]`.

Empirical testing showed that this execution path diverges sharply from
Procedure A in telemetry: ServiceNow writes a single outer
`syslog_transaction` row with a distinct transaction type (`type=batch_rest`),
`url=/api/now/v1/batch?`, and combined `output_length`. Inner
`/api/now/table/{table}` sub-requests are not recorded as child
`syslog_transaction` rows, concealing target table names from database
transaction logs (see [`DEFENSIVE_RECOMMENDATIONS.md`][snow-defensive] for
opt-in debug flag behavior).

To reduce Batch API exposure, lock down `api_path=now/batch` via
`sys_api_access_policy` (with `enforce_for_interactive_session=true`), apply
per-role `sys_rate_limit_rules`, cap `glide.rest.batch.max.inputSize` /
`max.outputSize`, and set `glide.uxf.disable_rest_batching=true` if UXF client
batching is unnecessary—see
[`DEFENSIVE_RECOMMENDATIONS.md`][snow-defensive-batch] for full guidance.

#### Detection Data Model

![DDM for TRR013EE1.SNOW.B](ddms/trr013ee1_snow_b.png)

The DDM shows `syslog_transaction` capturing only the outer `batch_rest`
dispatch envelope (`/api/now/v1/batch?`), with inner table sub-requests and
batched responses carrying no native telemetry. Source JSON:
[`trr013ee1_snow_b.json`][ddm-b].

### Procedure C: GraphQL API Query Collection (`TRR013EE1.SNOW.C`)

An adversary with access to ServiceNow's GraphQL endpoint submits a
`POST /api/now/graphql` request carrying a GraphQL query (such as a
`GlideRecord_Query` selection targeting `kb_knowledge` or another permitted
table) inside the JSON request body. In testing on ServiceNow Brazil, an
`itil`-role account retrieved live `kb_knowledge` fields via
`GlideRecord_Query` using an API key bound to `now/graphql`.

ServiceNow records only a generic `syslog_transaction` entry (`type=rest`,
`url=/api/now/graphql?`). The GraphQL query string, queried table name, and
requested field names are omitted from database tables (opt-in
`glide.graphql.debug=true` writes AST traces with scrubbed predicates only to
per-node `localhost_log` files).

To reduce GraphQL exposure, restrict `api_path=now/graphql` via
`sys_api_access_policy` and `sys_rate_limit_rules`, keep schema introspection
disabled, and rely on an external API gateway or Log Export Service (LES)
streaming of `localhost_log` for deeper query visibility—see
[`DEFENSIVE_RECOMMENDATIONS.md`][snow-defensive-graphql] for details.

#### Detection Data Model

![DDM for TRR013EE1.SNOW.C](ddms/trr013ee1_snow_c.png)

The DDM captures the `/api/now/graphql?` transaction node as the only native
observable operation, while GraphQL query resolution and returned JSON have no
native database telemetry. Source JSON: [`trr013ee1_snow_c.json`][ddm-c].

### Procedure D: Direct URL Export Processor Collection (`TRR013EE1.SNOW.D`)

An adversary holding an authenticated UI session cookie (or Basic
Authentication where permitted) invokes ServiceNow's legacy list export URL
processors directly via `GET /{table}_list.do?JSONv2`, `?CSV`, `?XML`,
`?EXCEL`, or `?PDF` with optional `sysparm_query` and `sysparm_record_count`
parameters. Because these endpoints are handled by legacy UI servlets rather
than the `/api/*` REST router, they reject `x-sn-apikey` and bypass REST API
Access Policies.

Empirical validation across `?JSONv2`, `?CSV`, and `?XML` confirmed that all
three variants strip query parameters in `syslog_transaction.url`, logging only
`/{table}_list.do`. Within `syslog_transaction`, `?JSONv2` emits `type=json`
whereas `?CSV` and `?XML` emit `type=export`.

To limit synchronous bulk extraction volume, lower the default 10,000-row list
export caps (`glide.ui.export.limit` and format-specific properties)—see
[`DEFENSIVE_RECOMMENDATIONS.md`][snow-defensive-bulk].

#### Detection Data Model

![DDM for TRR013EE1.SNOW.D](ddms/trr013ee1_snow_d.png)

The DDM illustrates the legacy URL processor chokepoint in `syslog_transaction`
(`type=json` or `type=export`, `url=/{table}_list.do`), with row serialization
and file streaming unlogged natively. Source JSON:
[`trr013ee1_snow_d.json`][ddm-d].

### Procedure E: Service Portal Page and Widget Collection (`TRR013EE1.SNOW.E`)

An adversary leverages ServiceNow's Service Portal REST endpoints
(`GET /api/now/sp/page?id=list&table={table}` or
`POST /api/now/sp/widget/{widget_sys_id}`) to execute server-side widget code
that queries repository tables and returns serialized JSON. As documented in
public `widget-simple-list` research, widgets marked `public=true` in
`sp_widget` accept unauthenticated `POST` requests as `guest`, and widgets
using `GlideRecord` rather than `GlideRecordSecure` bypass table ACLs.

Empirical testing on ServiceNow Brazil showed two notable telemetry differences
relative to Procedure A: `syslog_transaction` (`type=rest`) preserves the query
string in `url` (for example, `/api/now/sp/page?id=list&table=kb_knowledge` and
`/api/now/sp/widget/{sys_id}?t=kb_knowledge`), and calling portal page/widget
endpoints without a `portalId` generates `syslog` entries from
`com.glide.ui.ServletErrorListener`. Unauthenticated widget calls log with
`sys_created_by=guest`.

To reduce unauthenticated and ACL-bypassing exposure, audit `sp_widget` for
`public=true` and use `GlideRecordSecure` in custom widget scripts—see
[`DEFENSIVE_RECOMMENDATIONS.md`][snow-defensive-attack-surface].

#### Detection Data Model

![DDM for TRR013EE1.SNOW.E](ddms/trr013ee1_snow_e.png)

The DDM shows `syslog_transaction` and auxiliary `syslog`
(`ServletErrorListener`) telemetry on the Service Portal execution node, while
widget script execution and returned JSON have no native telemetry. Source JSON:
[`trr013ee1_snow_e.json`][ddm-e].

### Procedure F: Attachment REST API Download (`TRR013EE1.SNOW.F`)

An adversary enumerates attachment metadata in `sys_attachment` (or obtains an
attachment `sys_id`) and downloads the binary file via
`GET /api/now/attachment/{sys_id}/file` using REST authentication
(`x-sn-apikey`, OAuth, Basic, or cookie). ServiceNow enforces Read ACLs on
`sys_attachment`, `sys_attachment_doc`, and the parent record before streaming
the binary bytes.

Empirical testing on ServiceNow Brazil revealed a critical asymmetry with
Procedure G: downloading a 106,879-byte attachment through
`/api/now/attachment/{sys_id}/file` wrote one `syslog_transaction` record
(`type=rest`, `url=/api/now/attachment/{sys_id}/file?`, `output_length=106879`)
without emitting `sysevent` (`attachment.read`).

Pair per-user `/api/now/attachment/*` rate limits and `sys_attachment_doc`
restrictions with monitoring across both attachment paths—see
[`DEFENSIVE_RECOMMENDATIONS.md`][snow-defensive-attachments].

#### Detection Data Model

![DDM for TRR013EE1.SNOW.F](ddms/trr013ee1_snow_f.png)

The DDM highlights `syslog_transaction` as the sole observable surface for REST
Attachment API downloads, while chunk reading and binary delivery have no native
telemetry. Source JSON: [`trr013ee1_snow_f.json`][ddm-f].

### Procedure G: Legacy UI Attachment Processor Download (`TRR013EE1.SNOW.G`)

An adversary holding an authenticated browser session cookie (or Basic
Authentication) downloads an attachment binary directly through the legacy UI
attachment processor via `GET /sys_attachment.do?sys_id={sys_id}`. As a legacy
`*.do` processor, this endpoint rejects `x-sn-apikey` and bypasses REST API
Access Policies.

Empirical testing against the exact same attachment used in Procedure F proved
that `/sys_attachment.do` produces the **exact inverse telemetry** of the REST
Attachment API: ServiceNow emits a rich `sysevent` record
(`name=attachment.read`, `table=sys_attachment`, `instance={sys_id}`,
`parm1={file_name}`, `parm2={parent_table}`, `user_name={user}`) while omitting
`syslog_transaction`.

Because this path and Procedure F split telemetry across separate tables,
monitor `sysevent` (`attachment.read`) alongside REST Attachment API
`syslog_transaction` logs—see
[`DEFENSIVE_RECOMMENDATIONS.md`][snow-defensive-attachments].

#### Detection Data Model

![DDM for TRR013EE1.SNOW.G](ddms/trr013ee1_snow_g.png)

The DDM marks the `/sys_attachment.do` HTTP request as having no native
telemetry and identifies `sysevent` (`name=attachment.read`) as the primary
observable operation. Source JSON: [`trr013ee1_snow_g.json`][ddm-g].

### Procedure H: Direct SOAP Web Service Collection (`TRR013EE1.SNOW.H`)

An adversary queries repository tables through ServiceNow's legacy Direct SOAP
Web Service servlet (`POST /{table}.do?SOAP`) using a `<getRecords>` XML
envelope and `SOAPAction` header. The same underlying SOAP interface also
powers the ServiceNow ODBC driver.

Empirical validation on ServiceNow Brazil confirmed that a hijacked browser
session cookie (`JSESSIONID`) for an account holding `soap_query` and table
read permissions authenticates `POST /{table}.do?SOAP` directly without Basic
Authentication or WS-Security, while `x-sn-apikey` is rejected. Under default
settings, `syslog_transaction` records a distinct transaction type
(`type=soap`) with `url=/{table}.do` (`?SOAP` stripped) and `output_length`,
while omitting the `SOAPAction` and XML filter predicates. When the opt-in
property `glide.processor.debug.SOAPProcessor=true` is enabled, ServiceNow
writes the complete incoming SOAP XML envelope directly to `syslog`
(`source=SOAPProcessor`, `sys_created_by=<user>`).

To reduce Direct SOAP exposure, configure `sys_soap_api_access_policy`, strip
`soap_query` from interactive roles, and enforce
`glide.soap.require_ws_security=true` (or disable Direct Web Services where
legacy SOAP/ODBC is unused)—see
[`DEFENSIVE_RECOMMENDATIONS.md`][snow-defensive-attack-surface].

#### Detection Data Model

![DDM for TRR013EE1.SNOW.H](ddms/trr013ee1_snow_h.png)

The DDM captures the SOAP servlet dispatch in `syslog_transaction`
(`type=soap`, `url=/{table}.do`) and optional `syslog` (`SOAPProcessor`)
envelope logging, with SOAP response delivery unlogged natively. Source JSON:
[`trr013ee1_snow_h.json`][ddm-h].

### Procedure I: Report Definition Staging and Extraction (`TRR013EE1.SNOW.I`)

An adversary with reporting or administrative privileges (`report_admin` or
`admin`) creates or modifies a persistent report definition in `sys_report`
(or an Export Set in `sys_export_set` / `sys_export_definition`) targeting a
sensitive table, then runs or schedules it to collect or deliver bulk records
via UI export, email attachment, or MID Server.

Unlike stateless read procedures (Procedures A through H), report staging
modifies audited platform metadata. Empirical testing confirmed that creating
and deleting a `sys_report` record via `POST` / `DELETE
/api/now/table/sys_report` writes field-level `sys_audit` rows
(`tablename=sys_report`, `fieldname=name`, and `DELETED` upon cleanup) in
addition to `syslog_transaction` (`type=rest`). On ServiceNow Brazil, report
and export execution tables are named `report_stats`,
`report_stats_executions`, and `sys_export_set_log`.

#### Detection Data Model

![DDM for TRR013EE1.SNOW.I](ddms/trr013ee1_snow_i.png)

The DDM highlights the write-backed `Create Report Definition` node emitting
both `syslog_transaction` and `sys_audit` (`tablename=sys_report`),
distinguishing this staged collection path from stateless reads. Source JSON:
[`trr013ee1_snow_i.json`][ddm-i].

### Procedure J: Server-Side Scripted Table Extraction (`TRR013EE1.SNOW.J`)

A privileged adversary executes server-side Glide JavaScript calling
`GlideRecord` (or `GlideSysAttachment`) to read arbitrary repository tables
directly inside ServiceNow's Rhino/Java engine. Because ServiceNow supports
many distinct server-side script execution paths—including Background Scripts,
Fix Scripts, Scheduled Scripts, Business Rules, and report/encoded-query script
filters noted in [MDSec's ServiceNow study][mdsec-snow]—those execution paths
belong in the dedicated script-execution TRR ([`TRR6AEB22`][trr-script-exec])
rather than being duplicated here.

What is unique to `T1213` is whether a **table read** performed by an arbitrary
script is natively observable. Under default ServiceNow logging, the underlying
`GlideRecord` read itself is **invisible at the table layer**: `sys_audit` is
write-only, `GlideRecord` bypasses ACLs and `kb_use`, and internal database
`SELECT` queries are not logged to `syslog_transaction` or `syslog`. Defenders
can determine which tables a script accessed only **indirectly**:

1. **Upstream script-body logging**: When the invoking execution vector logs
   the verbatim script text—as empirically verified on Brazil for
   `/sys.scripts.do`, which logs the full script in `syslog_transaction`
   (`type=other`), `syslog` (`source=ScriptBackgroundCheck`), and
   `sys_script_execution_history` (`script`, `result`, `transaction`)—and the
   table name is not dynamically constructed or obfuscated.
2. **Interactive SQL debugging**: Session-scoped diagnostics such as `Debug
   SQL` (`sysparm_debug=sql`) expose generated SQL queries for troubleshooting,
   but are not a continuous production audit log.

To limit privileged script-execution exposure, minimize permanent `admin`
membership and require break-glass or JIT elevation—see
[`DEFENSIVE_RECOMMENDATIONS.md`][snow-defensive-attack-surface].

#### Detection Data Model

![DDM for TRR013EE1.SNOW.J](ddms/trr013ee1_snow_j.png)

The DDM delegates the script-execution trigger to [`TRR6AEB22`][trr-script-exec]
and isolates the `T1213`-specific gap: `GlideRecord` table reads and output
staging produce no native read telemetry. Source JSON:
[`trr013ee1_snow_j.json`][ddm-j].

### Telemetry Coverage Summary

The table below summarizes which native ServiceNow database tables emit records
for each procedure under default Brazil logging settings (`Yes` = recorded,
`Conditional` = depends on config/inputs, `Opt-in` = requires debug property,
`No` = no entries observed):

| Procedure | `syslog_transaction` | `sysevent` | `kb_use` / `ts_query_kb` | `sys_audit` | `sys_export_set_log` | `syslog` | `sys_script_execution_history` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| A: REST Table API | Yes (`type=rest`; params stripped if denylisted) | No | No | No | No | No | No |
| B: REST Batch API | Yes (`type=batch_rest`; outer envelope only) | No | No | No | No | No | No |
| C: GraphQL API | Yes (`type=rest`; query body omitted) | No | No | No | No | No | No |
| D: URL Export Processor | Yes (`type=json` or `export`; params stripped) | No | No | No | No | No | No |
| E: Service Portal | Yes (`type=rest`; params kept) | No | No | No | No | Conditional (`ServletErrorListener`) | No |
| F: Attachment REST API | Yes (`type=rest`; `sys_id` kept) | No | No | No | No | No | No |
| G: Legacy `sys_attachment.do` | No | Yes (`attachment.read`) | No | No | No | No | No |
| H: Direct SOAP | Yes (`type=soap`; body omitted) | No | No | No | No | Opt-in (`SOAPProcessor`) | No |
| I: Report Staging | Yes (`type=rest`) | No | No | Yes (`sys_report`) | No (staging only) | No | No |
| J: Server-Side Script | Conditional (`type=other` on `/sys.scripts.do`) | No | No | No | No | Conditional (`ScriptBackgroundCheck`) | Conditional (`/sys.scripts.do`) |

## Available Emulation Tests

| ID | Link |
| --- | --- |
| TRR013EE1.SNOW.A | [ART T1213][art-t1213] |
| TRR013EE1.SNOW.B | [ART T1213][art-t1213] |
| TRR013EE1.SNOW.C | [ART T1213][art-t1213] |
| TRR013EE1.SNOW.D | [ART T1213][art-t1213] |
| TRR013EE1.SNOW.E | [ART T1213][art-t1213] |
| TRR013EE1.SNOW.F | [ART T1213][art-t1213] |
| TRR013EE1.SNOW.G | [ART T1213][art-t1213] |
| TRR013EE1.SNOW.H | [ART T1213][art-t1213] |
| TRR013EE1.SNOW.I | [ART T1213][art-t1213] |
| TRR013EE1.SNOW.J | [ART T1213][art-t1213] |

## References

- [MITRE ATT&CK T1213: Data from Information Repositories][T1213]
- [Thriving Defense: Trusted Service Infrastructure (TSI)][tsi-ref]
- [Thriving Defense: Writing TRRs for TSI][tsi-trrs]
- [ServiceNow: About ServiceNow (Fortune 500 adoption)][snow-about]
- [MDSec: When it Snows it Pours - Anatomy of a ServiceNow Red Team][mdsec-snow]
- [ServiceNow Documentation: Table API][snow-table-api]
- [ServiceNow Documentation: Batch API][snow-batch-api]
- [ServiceNow Documentation: Attachment API][snow-attachment-api]
- [ServiceNow Documentation: GraphQL API][snow-graphql-api]
- [ServiceNow Documentation: Direct Web Services (SOAP)][snow-soap]
- [ServiceNow Documentation: URL Data Export][snow-export]
- [ServiceNow Documentation: REST API Access Policies][snow-api-policy]

[T1213]: https://attack.mitre.org/techniques/T1213/
[tsi-ref]: https://thrivingdefense.com/reference/Trusted-Service-Infrastructure-(TSI)
[tsi-trrs]: https://thrivingdefense.com/methodology/Writing-TRRs-for-TSI
[snow-about]: https://www.servicenow.com/company.html
[mdsec-snow]: https://www.mdsec.co.uk/2023/12/when-it-snows-it-pours-anatomy-of-a-servicenow-red-team/
[snow-table-api]: https://docs.servicenow.com/bundle/xanadu-api-reference/page/integrate/inbound-rest/concept/c_TableAPI.html
[snow-batch-api]: https://docs.servicenow.com/bundle/xanadu-api-reference/page/integrate/inbound-rest/concept/batch-api.html
[snow-attachment-api]: https://docs.servicenow.com/bundle/xanadu-api-reference/page/integrate/inbound-rest/concept/c_AttachmentAPI.html
[snow-graphql-api]: https://docs.servicenow.com/bundle/xanadu-api-reference/page/integrate/graphql/concept/graphql-api.html
[snow-soap]: https://docs.servicenow.com/bundle/xanadu-api-reference/page/integrate/inbound-soap/concept/c_DirectWebServices.html
[snow-export]: https://docs.servicenow.com/bundle/xanadu-platform-administration/page/administer/exporting-data/concept/c_ExportingData.html
[snow-api-policy]: https://docs.servicenow.com/bundle/xanadu-platform-security/page/integrate/inbound-rest/concept/rest-api-access-policies.html
[art-t1213]: ../../../atomics/T1213/T1213.yaml
[snow-platform]: ../../../docs/platforms/servicenow.md
[snow-defensive]: ../../../controls/servicenow/DEFENSIVE_RECOMMENDATIONS.md
[snow-defensive-attack-surface]: ../../../controls/servicenow/DEFENSIVE_RECOMMENDATIONS.md#1-attack-surface-reduction-disable-or-restrict-high-risk-interfaces
[snow-defensive-bulk]: ../../../controls/servicenow/DEFENSIVE_RECOMMENDATIONS.md#4-slow-down-bulk-exfiltration-turning-prevention-into-detection-signal
[snow-defensive-attachments]: ../../../controls/servicenow/DEFENSIVE_RECOMMENDATIONS.md#d-force-single-file-attachment-retrieval--monitor-both-attachment-paths
[snow-defensive-batch]: ../../../controls/servicenow/DEFENSIVE_RECOMMENDATIONS.md#1a-disabling-or-restricting-the-rest-batch-api-apinowv1batch
[snow-defensive-graphql]: ../../../controls/servicenow/DEFENSIVE_RECOMMENDATIONS.md#d-closing-the-graphql-logging-gap-telemetry-enablement-guidance
[snow-ingestion]: ../../../controls/servicenow/INGESTION.md
[repo-todo]: ../../../docs/TODO.md
[trr-script-exec]: ../../trr6aeb22/snow/README.md
[ddm-a]: ddms/trr013ee1_snow_a.json
[ddm-b]: ddms/trr013ee1_snow_b.json
[ddm-c]: ddms/trr013ee1_snow_c.json
[ddm-d]: ddms/trr013ee1_snow_d.json
[ddm-e]: ddms/trr013ee1_snow_e.json
[ddm-f]: ddms/trr013ee1_snow_f.json
[ddm-g]: ddms/trr013ee1_snow_g.json
[ddm-h]: ddms/trr013ee1_snow_h.json
[ddm-i]: ddms/trr013ee1_snow_i.json
[ddm-j]: ddms/trr013ee1_snow_j.json
