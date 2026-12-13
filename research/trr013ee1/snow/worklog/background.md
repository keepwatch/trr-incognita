# Stage 1 Background Research: TRR013EE1 — Data from Information Repositories (ServiceNow)

- **Local ID**: `TRR013EE1`
- **External ID**: `T1213` (MITRE ATT&CK Enterprise — Collection: Data from Information Repositories)
- **Product / Platform**: ServiceNow (`snow`)
- **Stage**: Stage 1 (`hypothesized`) — claims marked `[?]` require empirical verification in an authorized ServiceNow test instance (e.g., Personal Developer Instance / PDI).

---

## 1. Prior Art & Framework Context

### MITRE ATT&CK (`T1213`)
- **Source**: MITRE ATT&CK — *Data from Information Repositories (T1213)* (`https://attack.mitre.org/techniques/T1213/`)
- **Tactic**: Collection
- **Summary**: Adversaries leverage internal enterprise repositories—such as wikis, ticketing systems, document stores, CRMs, and databases—to gather sensitive organizational intelligence (credentials, architecture diagrams, runbooks, PII, HR/IT records). Existing ATT&CK sub-techniques cover Confluence (`T1213.001`), SharePoint (`T1213.002`), Code Repositories (`T1213.003`), CRM Software (`T1213.004`), Messaging Applications (`T1213.005`), and Databases (`T1213.006`). ServiceNow spans ITSM ticketing, Knowledge Management, CMDB, HR Case Management, and attachment storage, mapping directly to parent technique `T1213`.

### Trusted Service Infrastructure (TSI) TRR Methodology
- **Source**: Andrew VanVleet (Thriving Defense) — *Writing TRRs for TSI* (`https://thrivingdefense.com/methodology/Writing-TRRs-for-TSI`)
- **Key framing**: ServiceNow is a prototypical Trusted Service Infrastructure (TSI) platform—high-value workflow, identity, configuration, and knowledge infrastructure targeted via stolen session cookies, compromised credentials, or misconfigured public endpoints. Unlike red team advisories that highlight one exploit chain, a TSI TRR must exhaustively map every distinct platform mechanism an adversary can use to achieve the technique so defenders can evaluate full coverage.

### Analogous TIRED Labs TRR Reference
- **Source**: TIRED Labs `TRR0019` — *Remote Email Collection (Exchange Online)* (`T1114.002`)
- **Key structural takeaway**: In SaaS collection TRRs, procedures are separated by distinct backend access/export paths and authorization models (e.g., user API access vs. app-role API vs. native bulk export/eDiscovery), while excluding prerequisite credential theft and host-side local cache extraction via an explicit Scope Statement.

### Red Team & Security Research on ServiceNow
- **Source**: MDSec — *When it Snows it Pours – Anatomy of a ServiceNow Red Team*
  - Highlights session hijacking/cookie reuse, pivoting through roles (such as `catalog_admin` and `action_designer`), abusing ServiceNow scripting capabilities, and persistent detection/auditing gaps on native platform data access.
- **Source**: Public ServiceNow Service Portal Widget Research (Oct 2023 — `widget-simple-list` / `sp_widget` misconfiguration; documented across ServiceNow KB guidance, HackTricks, and HHS HC3 advisories)
  - Demonstrated how Service Portal widgets executed via `/api/now/sp/widget/{widget_id}` accept dynamic table parameters (`t=<table_name>`) and—when misconfigured as public or using `GlideRecord` instead of `GlideRecordSecure`—act as arbitrary table read oracles bypassing standard UI and Table API expectations.

---

## 2. ServiceNow Repository Architecture

ServiceNow stores enterprise information across two primary data models inside its single-tenant relational database:

1. **Structured Table Records**:
   - Knowledge Management articles: `kb_knowledge` (organized under `kb_knowledge_base`)
   - IT & Security tickets: `incident`, `task`, `change_request`, `sc_req_item`, `sn_si_incident`
   - HR & People data: `sn_hr_core_case`, `sys_user`
   - Configuration Management Database (CMDB): `cmdb_ci` and child CI classes
   - Configuration & secrets-adjacent metadata: `sys_properties`, `discovery_credentials` (encrypted), `sys_journal_field` (work notes/comments)
2. **Unstructured File Attachments**:
   - **Source**: ServiceNow Docs — *Attachment API* & *Administering Attachments*
   - Attachments are split across two tables:
     - `sys_attachment`: metadata (`file_name`, `content_type`, `size_bytes`, `table_name`, `table_sys_id`).
     - `sys_attachment_doc`: binary file contents split into sequential 4 KB Base64-encoded chunks (`sys_attachment`, `position`, `data`).
   - Reading an attachment requires passing Read ACLs on both `sys_attachment` and `sys_attachment_doc` as well as parent-record read checks implemented in out-of-the-box scripted ACLs.

### Access Control Layers
- **Table & Field ACLs (`sys_security_acl`)**: Evaluated for UI, REST Table API, SOAP, URL processors, and `GlideRecordSecure`. Notably, server-side scripts using plain `GlideRecord` bypass ACL evaluation.
- **REST API Access Policies**: Can restrict authentication methods or roles on `/api/now/*` endpoints, but do **not** apply to legacy UI URL processors (`*_list.do?CSV`, `sys_attachment.do`), SOAP (`*.do?SOAP`), or server-side scripts `[?]`.
- **Knowledge User Criteria**: Separate read entitlement layer governing `kb_knowledge` visibility across Knowledge Management APIs and portals.
- **System Properties**: e.g., `glide.ui.permitted_tables` (controls UI/report access to protected system tables), `glide.ui.export.limit` / format row caps, `glide.basicauth.required.soap`.

---

## 3. Native ServiceNow Telemetry Surfaces (Theorized for T1213)

| Telemetry Source | Table / Mechanism | Theorized Coverage for Data Collection | Theorized Caveats / Blind Spots |
| --- | --- | --- | --- |
| **Transaction Logs** | `syslog_transaction` | Captures inbound HTTP requests (`url`, `sys_created_by` / `user`, `remote_ip`, `response_status`, `response_time`, `type`, `session`). Primary candidate chokepoint for HTTP-driven collection (`P1`–`P9`). | High volume & short table-rotation retention; does **not** record POST body contents (masking GraphQL queries, Batch API inner URLs, SOAP bodies, and POST-based widget/GlideAjax payloads) or returned record payloads `[?]`. |
| **System Events** | `sysevent` | Captures asynchronous events such as `attachment.read` (`instance` = attachment `sys_id`, `parm1` = user context, `parm2` = parent table). | Unclear whether `attachment.read` fires consistently across `/api/now/attachment`, `sys_attachment.do`, and raw Table API reads of `sys_attachment_doc` `[?]`. |
| **Knowledge View Log** | `kb_use` | Records article views and usage (`article`, `user`, `viewed`, `used`) from Knowledge UI/Portal flows (`kb_view.do`). | Theorized to be **bypassed** by direct Table API (`kb_knowledge`), URL export (`?CSV`/`?JSONv2`), SOAP, Export Sets, and `GlideRecord` scripts `[?]`. Unclear if `/api/sn_km_api/knowledge/articles` triggers `kb_use` `[?]`. |
| **Knowledge Search Log** | `ts_query_kb` | Records Zing text search terms against Knowledge Bases. | Only captures Zing searches; bypassed by direct encoded queries (`sysparm_query`) `[?]`. |
| **Field Audit Logs** | `sys_audit` / `sys_audit_delete` | Records inserts/updates/deletes on audited tables. | **Write-only**: stateless read/collection operations do **not** write to `sys_audit`. Relevant only when adversaries create staging objects (`sys_report`, `sys_export_set`, `sys_script_fix`, `sysauto_script`) `[?]`. |
| **Export Set History** | `sys_export_history` | Records Export Set runs (`export_set`, `state`, `records_exported`, `sys_created_by`). | Covers only `sys_export_set`; blind to ad-hoc URL exports (`?CSV`/`?JSONv2`), Table API, and Reports. |
| **Report Execution Stats** | `sys_report_stats` | Captures Core UI report run counts and duration metrics. | Performance-oriented; may lack per-execution user attribution `[?]`. |
| **System Logs** | `syslog` | Captures `source=ScriptBackgroundCheck` entries when `sys.scripts.do` executes background scripts, plus explicit `gs.info()`/`gs.log()` calls. | Does not reliably archive the full executed script body or queried tables by default `[?]`. |
| **Log Export Service (LES)** | Streaming export to SIEM | Streams `syslog_transaction`, `syslog`, `sysevent`, etc. off-instance. | Enterprise add-on; still constrained by what the underlying ServiceNow tables log. |

---

## 4. Key References Collected

- MITRE ATT&CK T1213: `https://attack.mitre.org/techniques/T1213/`
- Thriving Defense — Writing TRRs for TSI: `https://thrivingdefense.com/methodology/Writing-TRRs-for-TSI`
- ServiceNow Docs — Table API, Batch API, Attachment API, Knowledge Management API, GraphQL API, Export Sets, URL Export Processors, Transaction Logs (`syslog_transaction`), System Events (`sysevent`), Knowledge Use (`kb_use`)
- MDSec — *When it Snows it Pours – Anatomy of a ServiceNow Red Team*
- ServiceNow Service Portal Widget (`widget-simple-list`) security advisories (Oct 2023)
