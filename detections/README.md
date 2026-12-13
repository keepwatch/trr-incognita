# Detections

Detection engineering artifacts derived from empirically grounded Technique Research Reports (TRRs) in [`research/`](../research/). All detection logic, SIEM ingestion guidance, and Sigma rules live here—strictly separate from the discipline-neutral TRR reports.

## Generic Collection Detection Paradigms for SaaS / TSI

Because repository collection (`T1213`) consists primarily of **read ("access") operations** rather than state-changing writes, effective detection relies on three complementary layers:

1. **Structural / Bypass-Path Detections (Single-Event Sigma Rules)** — Flag collection through interfaces that bypass normal UI monitoring, hide queried tables, or are rarely used by human users:
   - Opaque envelope APIs (`POST /api/now/v1/batch`, `POST /api/now/graphql`)
   - Direct attachment chunk reads (`GET /api/now/table/sys_attachment_doc`)
   - Legacy URL export processors (`?CSV`, `?XML`, `?JSONv2`) and Direct SOAP (`?SOAP`)
   - Unauthenticated (`guest`) Service Portal widget/page table enumeration
   - Privileged server-side `GlideRecord` reads via Background Scripts (`sys.scripts.do`)
2. **Volumetric & Velocity Baselines (SIEM Aggregation / Thresholds)** — Catch legitimate-interface scraping (`Table API`, `Attachment REST API`, `sys_attachment.do`) by alerting on per-user or per-session spikes in:
   - Total `output_length` bytes transferred over rolling windows (`syslog_transaction`)
   - Distinct `sys_attachment` `instance` IDs read per user (`sysevent` `name=attachment.read`)
   - Request velocity against high-value tables (`kb_knowledge`, `sys_user`, `cmdb_ci`, `sn_hr_core_case`)
3. **Identity & Context Anomaly Correlation** — Detect hijacked session cookies or misused API keys:
   - Interactive user accounts invoking `type=soap`, `type=batch_rest`, or `/api/now/table/` endpoints
   - Session IDs (`session`) changing `remote_ip` / ASN mid-session, or API calls originating outside known corporate/integration egress ranges

## ServiceNow (`T1213` / `TRR9001`) Artifacts

| Artifact | Purpose |
| --- | --- |
| [`servicenow/INGESTION.md`](servicenow/INGESTION.md) | Which ServiceNow tables to ingest, collection methods (LES vs. Table API polling), and privacy-preserving log processing |
| [`servicenow/FIELD_MAPPING.md`](servicenow/FIELD_MAPPING.md) | Portable Sigma `logsource` taxonomy and field mappings to Splunk, Microsoft Sentinel, and Elastic ECS |
| [`sigma/T1213/`](sigma/T1213/) | Experimental behavioral Sigma rules targeting empirically verified ServiceNow collection chokepoints |

> **Status**: All Sigma rules ship `status: experimental` and require environment-specific baselining (allowlisting known integration accounts, MID Servers, and authorized automation).
