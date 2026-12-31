# Controls (Preventive & Detective)

Preventive hardening, telemetry ingestion, and detective control artifacts derived from empirically grounded Technique Research Reports (TRRs) in [`research/`](../research/). All Sigma rules, SIEM ingestion guides, and hardening recommendations live here—strictly separate from the discipline-neutral TRR reports.

## Opportunistic Detection Reality for `T1213`

Because repository collection (`T1213`) consists primarily of **read ("access") operations** that are part of normal everyday platform usage (viewing knowledge articles, opening tickets, downloading attachments), pure behavioral detection is **inherently opportunistic**—you cannot reliably alert on every single read without drowning analysts in false positives.

Effective defense therefore combines **preventive hardening & friction** (disabling redundant/opaque interfaces and throttling bulk extraction so adversaries are forced into slower, noisier activity) with **three complementary detection layers**:

1. **Preventive Hardening & Bulk-Exfiltration Friction** — Shrink the collection surface (disable or restrict Batch, GraphQL, Direct SOAP, public Service Portal widgets, and raw `sys_attachment_doc` Table API access) and enforce tight `sys_rate_limit_rules` + low export row caps (`glide.ui.export.limit`). Rate-limit hits generate high-signal entries in `sys_rate_limit_violations`.
2. **Structural / Bypass-Path Detections (Single-Event Sigma Rules)** — Flag collection through interfaces that hide queried tables, bypass `attachment.read`, or bypass normal UI workflows:
   - Opaque envelope APIs (`POST /api/now/v1/batch`, `POST /api/now/graphql`)
   - Direct attachment chunk reads (`GET /api/now/table/sys_attachment_doc`)
   - Legacy URL export processors (`?CSV`, `?XML`, `?JSONv2`) and Direct SOAP (`?SOAP`)
   - Unauthenticated (`guest`) Service Portal widget/page table enumeration
   - Privileged server-side `GlideRecord` reads via Background Scripts (`sys.scripts.do`)
3. **Volumetric, Velocity & Identity-Context Correlation** — Catch legitimate-interface scraping (`Table API`, `Attachment REST API`, `sys_attachment.do`) via per-user/per-session spikes in `output_length` bytes, distinct `sys_attachment` `instance` IDs (`sysevent` `attachment.read`), `sys_rate_limit_violations`, or off-egress/session-hijack anomalies.

## ServiceNow (`T1213` / `TRR013EE1`, `T1552` / `TRR22BC53`, & `T1059.007` / `TRR6AEB22`) Artifacts

| Artifact | Purpose |
| --- | --- |
| [`servicenow/DEFENSIVE_RECOMMENDATIONS.md`](servicenow/DEFENSIVE_RECOMMENDATIONS.md) | Platform-wide ServiceNow hardening: interface lockdown (Batch, GraphQL, SOAP, credential stores, `sys_attachment_doc`, public widgets), delegated scripting role & `T1059.007` hardening, System Scheduler logging gap mitigation (`TRR6AEB22.SNOW.C`), exact 11-table `glide.parameter.dump.table_denylist` tuning + log-pipeline scrubbing/HMAC specification, `output_length=0` ACL-probe detection, and bulk-exfiltration throttling (`sys_rate_limit_rules`, export caps, quotas, IP pinning) |
| [`servicenow/INGESTION.md`](servicenow/INGESTION.md) | Platform-wide ServiceNow telemetry ingestion guide (`syslog_transaction`, `sys_update_xml`/`sys_update_version`, `sys_progress_worker`, `sys_flow_context`, `sys_import_set`, `sys_gs_incompatible_scripts`, `ts_query`, `sysevent`, `syslog`, `sys_script_execution_history`, `sys_audit`, `sys_rate_limit_violations`, and node `v_logfiles` via LES vs. Table API polling vs. API gateway) |
| [`servicenow/FIELD_MAPPING.md`](servicenow/FIELD_MAPPING.md) | Portable Sigma `logsource` taxonomy and field mappings to Splunk, Microsoft Sentinel, and Elastic ECS |
| [`sigma/T1213/`](sigma/T1213/) | Experimental behavioral Sigma rules targeting empirically verified ServiceNow collection chokepoints (`snow_opaque_api_collection.yml` also covers Batch/GraphQL search in `TRR22BC53.SNOW.E` and `TRR22BC53.SNOW.F`) |
| [`sigma/T1552/`](sigma/T1552/) | Experimental behavioral Sigma rules for ServiceNow credential hunting, `output_length=0` ACL probes, REST `Password2` store access, Background Script decryption, and KMF `Access Denied` errors (`TRR22BC53.SNOW.A`–`D`) |
| [`sigma/T1059.007/`](sigma/T1059.007/) | Experimental Sigma rules covering empirically verified ServiceNow server-side script execution surfaces (`TRR6AEB22.SNOW.A`–`M`): Background Scripts, Fix Scripts (`sys_progress_worker`), System Scheduler (`sys_trigger`/`sysauto_script`), `sys_update_xml` metadata authoring, `SECLOG` `GLIDE_RECORD_ACCESS`, Workflow Studio Action Tests, Import Set REST, and Guarded Script Evaluator (`rhino.sandbox`) probes |

> **Status**: All Sigma rules ship `status: experimental` and require environment-specific baselining (allowlisting known integration accounts, MID Servers, and authorized automation).
