# Remote System Discovery (ServiceNow)

## Metadata

| Key | Value |
| --- | --- |
| ID | TRR8FD520 |
| External IDs | [T1018] |
| Tactics | Discovery |
| Platforms | ServiceNow |
| Contributors | Research Contributor |

### Scope Statement

This report documents how adversaries enumerate MID (Management,
Instrumentation, and Discovery) Server bridge hosts, capabilities, assigned
internal IP ranges, and discovered CMDB server and network inventories inside a
ServiceNow instance through the REST Table API, Batch API, GraphQL API, legacy
URL list export processors, Direct SOAP web services, and server-side
background scripts. Initial session or API-key compromise and active command
execution on a MID Server host operating system are out of scope.

Empirical telemetry observations in this report were validated against a
ServiceNow Brazil release instance under default instance logging settings.

## Technique Overview

ServiceNow acts as [Trusted Service Infrastructure (TSI)][tsi-ref] that bridges
cloud SaaS administration to on-premises networks via MID Servers alongside
enterprise CMDB inventories. As noted in [MDSec's ServiceNow
research][mdsec-snow], enumerating `ecc_agent*` and `cmdb_ci_*` tables gives an
adversary immediate reconnaissance of internal hostnames, management IP
systems, CIDR scan ranges, and protocol bridges without sending a single probe
across the corporate network.

## Technical Background

### Infrastructure & MID Server Data Model

ServiceNow partitions internal system discovery across two primary table
groups:

- **MID Server control-plane tables**: `ecc_agent` (MID Server hosts, hostnames,
  IP addresses, status), `ecc_agent_status`, `ecc_agent_capability` (SSH,
  PowerShell, WMI, SNMP, JDBC), `ecc_agent_property`, `ecc_agent_cluster`, and
  `ecc_agent_ip_range` (internal subnets bridged per MID Server).
- **CMDB & Discovery target tables**: `cmdb_ci_server`, `cmdb_ci_computer`,
  `cmdb_ci_network_adapter`, and `discovery_range_item`.

### Access Control Boundaries (`itil` vs. `admin`)

Empirical validation on stock ServiceNow Brazil revealed a sharp privilege
split between MID Server tables and CMDB server inventories:

| Table | `itil` REST Outcome | `admin` REST Outcome | `table_denylist` Status |
| --- | --- | --- | --- |
| `ecc_agent` | `HTTP 403` (`out=0`) | `HTTP 200` | Preserved |
| `ecc_agent_status` | `HTTP 403` (`out=0`) | `HTTP 200` | Preserved |
| `ecc_agent_capability` | `HTTP 403` (`out=0`) | `HTTP 200` | Preserved |
| `ecc_agent_property` | `HTTP 403` (`out=0`) | `HTTP 200` | Preserved |
| `ecc_agent_cluster` | `HTTP 403` (`out=0`) | `HTTP 200` | Preserved |
| `ecc_agent_ip_range` | `HTTP 403` (`out=0`) | `HTTP 200` | Preserved |
| `discovery_range_item` | `HTTP 403` (`out=0`) | `HTTP 200` | Preserved |
| `cmdb_ci_server` | `HTTP 200` (5 rows) | `HTTP 200` | Preserved |
| `cmdb_ci_computer` | `HTTP 200` (5 rows) | `HTTP 200` | Preserved |
| `cmdb_ci_network_adapter` | `HTTP 200` (3 rows) | `HTTP 200` | Preserved |

### Query Parameter Visibility & `HTTP 403` Logging Caveat

Unlike repository and credential tables covered by
`glide.parameter.dump.table_denylist`, **none** of the 10 tested MID Server,
Discovery range, or CMDB inventory tables are on the default 155-table denylist.
Every REST Table API, URL export processor (`?JSONv2`/`?CSV`), and Direct SOAP
(`?SOAP`) request preserves its URL query parameters verbatim in
`syslog_transaction.url`. On `itil` `HTTP 403` rejections, `syslog_transaction`
still logs `http_response_code=200` alongside `output_length=0`.

## Procedures

| ID | Title | Tactic |
| --- | --- | --- |
| TRR8FD520.SNOW.A | REST Table API MID Server and CMDB Enumeration | Discovery |
| TRR8FD520.SNOW.B | REST Batch API Opaque-Envelope Discovery | Discovery |
| TRR8FD520.SNOW.C | GraphQL API Infrastructure Query | Discovery |
| TRR8FD520.SNOW.D | Direct URL Export Processor Enumeration | Discovery |
| TRR8FD520.SNOW.E | Direct SOAP Web Service Enumeration | Discovery |
| TRR8FD520.SNOW.F | Server-Side Background Script Discovery | Discovery |

### Procedure A: REST Table API MID Server and CMDB Enumeration (TRR8FD520.SNOW.A)

An adversary with a valid REST token (`x-sn-apikey`, OAuth, or cookie) queries
`GET /api/now/table/{ecc_agent*|cmdb_ci_*|discovery_range_item}`. Standard
`itil` callers successfully read `cmdb_ci_server`, `cmdb_ci_computer`, and
`cmdb_ci_network_adapter`, whereas MID Server and `discovery_range_item` reads
require `admin` or MID Server roles.

#### Detection Data Model

![TRR8FD520.SNOW.A Detection Data Model](ddms/trr8fd520_snow_a.png)

All 20 REST Table API probes wrote `syslog_transaction` entries (`type=rest`)
preserving full query parameters; `itil` `403` denials logged
`http_response_code=200` and `output_length=0`.

### Procedure B: REST Batch API Opaque-Envelope Discovery (TRR8FD520.SNOW.B)

An adversary wraps `ecc_agent` and `cmdb_ci_server` Table API reads inside
`POST /api/now/v1/batch`. Inner sub-requests enforce individual table ACLs
(`mid=403`, `srv=200` for `itil`).

#### Detection Data Model

![TRR8FD520.SNOW.B Detection Data Model](ddms/trr8fd520_snow_b.png)

ServiceNow logged a single `syslog_transaction` entry (`type=batch_rest`,
`url=/api/now/v1/batch?`), concealing both discovered table names and query
parameters.

### Procedure C: GraphQL API Infrastructure Query (TRR8FD520.SNOW.C)

An adversary invokes `POST /api/now/graphql` using `GlideRecord_Query` against
`cmdb_ci_server` or `ecc_agent`. In lab validation, `itil` retrieved 5 live
`cmdb_ci_server` records (`output_length=548`).

#### Detection Data Model

![TRR8FD520.SNOW.C Detection Data Model](ddms/trr8fd520_snow_c.png)

ServiceNow recorded `type=rest`, `url=/api/now/graphql?` with zero queried
table or field visibility in database logs (`sys_audit=0`).

### Procedure D: Direct URL Export Processor Enumeration (TRR8FD520.SNOW.D)

An adversary with a session cookie invokes `/{table}_list.do?JSONv2` or `?CSV`
against `cmdb_ci_server` or `ecc_agent`.

#### Detection Data Model

![TRR8FD520.SNOW.D Detection Data Model](ddms/trr8fd520_snow_d.png)

Because neither table is in `table_denylist`, `syslog_transaction` preserved
full URL parameters (`type=json` for `?JSONv2`, `type=export` for `?CSV`).

### Procedure E: Direct SOAP Web Service Enumeration (TRR8FD520.SNOW.E)

An adversary sends SOAP `getRecords` envelopes to `/cmdb_ci_server.do?SOAP` or
`/ecc_agent.do?SOAP` using a browser session cookie or Basic Auth.

#### Detection Data Model

![TRR8FD520.SNOW.E Detection Data Model](ddms/trr8fd520_snow_e.png)

ServiceNow logged `syslog_transaction` (`type=soap`,
`url=/cmdb_ci_server.do?SOAP`, `output_length=15233`), omitting the XML body by
default.

### Procedure F: Server-Side Background Script Discovery (TRR8FD520.SNOW.F)

An `admin` submits `GlideRecord` sweeps across `ecc_agent`, `cmdb_ci_server`,
and `discovery_range_item` via `POST /sys.scripts.do`, bypassing table ACLs.

#### Detection Data Model

![TRR8FD520.SNOW.F Detection Data Model](ddms/trr8fd520_snow_f.png)

ServiceNow recorded the full verbatim script across `syslog`
(`source=ScriptBackgroundCheck`), `syslog_transaction` (`type=other`), and
`sys_script_execution_history`.

## Available Emulation Tests

All procedures are paired with bounded, read-only Atomic Red Team tests in
[`atomics/T1018/T1018.yaml`][art-t1018]:

| Procedure | Emulation Test(s) |
| --- | --- |
| `TRR8FD520.SNOW.A` | `TRR8FD520.SNOW.A — ServiceNow MID Server and CMDB Table Enumeration via REST Table API` |
| `TRR8FD520.SNOW.B` | `TRR8FD520.SNOW.B — ServiceNow Batch API Opaque MID and CMDB Discovery` |
| `TRR8FD520.SNOW.C` | `TRR8FD520.SNOW.C — ServiceNow GraphQL MID and CMDB Discovery` |
| `TRR8FD520.SNOW.D` | `TRR8FD520.SNOW.D — ServiceNow URL Export Processor CMDB Server Enumeration` |
| `TRR8FD520.SNOW.E` | `TRR8FD520.SNOW.E — ServiceNow Direct SOAP CMDB Server Enumeration` |
| `TRR8FD520.SNOW.F` | `TRR8FD520.SNOW.F — ServiceNow Background Script MID Server and CMDB Sweep` |

## References

- [MITRE ATT&CK T1018: Remote System Discovery][T1018]
- [Trusted Service Infrastructure (TSI) — Thriving Defense][tsi-ref]
- [MDSec: Exploring ServiceNow for Red Team Operations][mdsec-snow]

[T1018]: https://attack.mitre.org/techniques/T1018/
[tsi-ref]: https://thrivingdefense.com/reference/Trusted-Service-Infrastructure-(TSI)
[mdsec-snow]: https://www.mdsec.co.uk/2023/02/exploring-servicenow-for-red-team-operations/
[art-t1018]: ../../../atomics/T1018/T1018.yaml
