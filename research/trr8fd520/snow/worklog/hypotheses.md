# Stage 1 Hypotheses: TRR8FD520 — Remote System Discovery (ServiceNow)

- **Local ID**: `TRR8FD520`
- **External ID(s)**: `T1018` (Remote System Discovery)
- **Product / Platform**: ServiceNow (`snow`)
- **Status**: `hypothesized`

## Scope & Boundaries

- **In scope**: Discovering MID Server hosts, capabilities, assigned IP ranges, CMDB server/computer/network-adapter inventories, Discovery schedules/ranges, and live `ecc_queue` agent names through ServiceNow REST Table API, Batch API, GraphQL API, legacy URL list export processors, Direct SOAP web services, and server-side Background Scripts.
- **Out of scope**: Compromising ServiceNow credentials/cookies (`T1078`, `T1539`), executing commands on a MID Server (`T1059`), or scanning hosts directly from an OS host.

## MECE Candidate Procedures (`P1`–`P7`)

| Candidate | Proposed Execution Surface / Tables | Required Privileges | Overlap / Merge Suspect | Paired ART Test |
| --- | --- | --- | --- | --- |
| `P1` | REST Table API against MID Server control tables (`ecc_agent`, `ecc_agent_status`, `ecc_agent_capability`, `ecc_agent_property`, `ecc_agent_cluster`, `ecc_agent_ip_range`) | Test `itil` vs `admin` `[?]` | Same handler as `P2` unless ACL boundary or denylist differs `[?]` | `T1018` Test #1 |
| `P2` | REST Table API against CMDB & Discovery target tables (`cmdb_ci_server`, `cmdb_ci_computer`, `cmdb_ci_network_adapter`, `discovery_range_item`, `ecc_queue`) | `itil` / `cmdb_read` vs `admin` `[?]` | Likely merges with `P1` (`GET /api/now/table/{table}`) | `T1018` Test #2 |
| `P3` | REST Batch API (`POST /api/now/v1/batch`) wrapping `ecc_agent` & `cmdb_ci_server` queries | `x-sn-apikey` (`now/batch`) | Opaque envelope hiding queried tables (`batch_rest`) | `T1018` Test #3 |
| `P4` | GraphQL API (`POST /api/now/graphql`) `GlideRecord_Query` on `ecc_agent` / `cmdb_ci_server` | `x-sn-apikey` (`now/graphql`) + ACL `[?]` | Opaque envelope (`rest`, `url=/api/now/graphql?`) | `T1018` Test #4 |
| `P5` | Legacy URL List Export Processor (`/{table}_list.do?JSONv2` & `?CSV`) | Session cookie (`itil` / `admin`) | Distinct `json`/`export` processor rejecting `x-sn-apikey` | `T1018` Test #5 |
| `P6` | Direct SOAP Web Service (`/{table}.do?SOAP` `getRecords`) | Session cookie (`soap_query` / `admin`) | Distinct `soap` processor | `T1018` Test #6 |
| `P7` | Server-Side Background Script (`POST /sys.scripts.do`) querying `ecc_agent` & `cmdb_ci_server` | `admin` session + `sysparm_ck` | Distinct ACL-bypassing `GlideRecord` path | `T1018` Test #7 |

## Open Verification Questions (`[?]`)

1. `[?]` **`itil` vs. `admin` ACL boundaries**: Can a low-privilege `itil` user read `ecc_agent`, `ecc_agent_status`, `ecc_agent_capability`, `ecc_agent_ip_range`, `discovery_range_item`, `cmdb_ci_server`, `cmdb_ci_computer`, or `cmdb_ci_network_adapter` over REST Table API or GraphQL?
2. `[?]` **Denylist coverage**: Are any MID Server, Discovery range, or CMDB inventory tables listed in `glide.parameter.dump.table_denylist` on Brazil?
3. `[?]` **GraphQL schema exposure**: Is `ecc_agent` or `cmdb_ci_server` queryable via `GlideRecord_Query` in `/api/now/graphql` for `itil` vs. `admin`?
4. `[?]` **URL Export & SOAP (`*.do`) support**: Do `/cmdb_ci_server_list.do?JSONv2`/`?CSV` and `/cmdb_ci_server.do?SOAP` (or `ecc_agent`) succeed and log `type=json`/`export`/`soap`?
