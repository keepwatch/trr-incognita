# Stage 2 Telemetry Analysis & Procedure Consolidation: TRR8FD520

- **Local ID**: `TRR8FD520`
- **External ID(s)**: `T1018` (Remote System Discovery)
- **Target Environment**: ServiceNow Brazil release (default instance logging; `glide.parameter.dump.table_denylist` has 155 tables, 0 of which cover MID Server or CMDB inventory tables)
- **Execution Date**: `2026-12-16` (UTC)
- **Raw Telemetry Location**: `telemetry/` (local, gitignored — all values sanitized)

## Candidate Execution Summary

| Candidate | Executed? | Actor(s) | Outcome | Observed Telemetry Sources | Key Sanitized Indicators | Merged Into |
| --- | --- | --- | --- | --- | --- | --- |
| `P1` (MID Tables REST) | Yes | `itil` & `admin` | `itil`: `403` on all 6 (`ecc_agent*`). `admin`: `200` on all 6 (`ecc_agent_capability=5`, `ecc_agent_property=5`, `ecc_agent_ip_range=1`) | `syslog_transaction` (`13` rows) | `type=rest`, **full query params preserved verbatim** (not in denylist). `itil` `403`s recorded `http_response_code=200`, **`output_length=0`** | `TRR8FD520.SNOW.A` |
| `P2` (CMDB & Discovery Tables REST) | Yes | `itil` & `admin` | `itil`: `200` on `cmdb_ci_server` (5), `cmdb_ci_computer` (5), `cmdb_ci_network_adapter` (3); `403` on `discovery_range_item`. `admin`: `200` (`discovery_range_item=3`). Both `400` on `discovery_schedule` (plugin absent) | `syslog_transaction` (`10` rows) | `type=rest`, query params preserved verbatim; `403`/`400` logged `http_response_code=200`, `output_length=0` | `TRR8FD520.SNOW.A` |
| `P3` (Batch API) | Yes | `itil` & `admin` | `itil`: `200` (`mid=403`, `srv=200`); `admin`: `200` (`mid=200`, `srv=200`) | `syslog_transaction` (`2` rows) | `type=batch_rest`, `url=/api/now/v1/batch?`, `output_length=2167`/`2054`; queried tables hidden | `TRR8FD520.SNOW.B` |
| `P4` (GraphQL API) | Yes | `itil` & `admin` | Both `HTTP 200`, 0 errors: `cmdb_ci_server` returned 5 rows (`output_length=548`); `ecc_agent` returned 0 rows (`output_length=60`) | `syslog_transaction` (`4` rows) | `type=rest`, `url=/api/now/graphql?`; queried tables and columns absent | `TRR8FD520.SNOW.C` |
| `P5` (URL Export `_list.do`) | Yes | `admin` cookie | `cmdb_ci_server_list.do?JSONv2` (`12,870B`), `?CSV` (`755B`), `ecc_agent_list.do?JSONv2` (`14B`) all `HTTP 200` | `syslog_transaction` (`3` rows) | `type=json` (`?JSONv2`) and `type=export` (`?CSV`); query params **preserved** (tables not in denylist) | `TRR8FD520.SNOW.D` |
| `P6` (Direct SOAP) | Yes | `admin` cookie | `cmdb_ci_server.do?SOAP` (`15,233B`, `getRecordsResult`); `ecc_agent.do?SOAP` (`307B`, 0 records) | `syslog_transaction` (`2` rows; `sysevent` heartbeat only) | `type=soap`, `url=/cmdb_ci_server.do?SOAP` and `/ecc_agent.do?SOAP` | `TRR8FD520.SNOW.E` |
| `P7` (Background Script) | Yes | `admin` cookie + `sysparm_ck` | Success (`ecc_agent=0`, `cmdb_ci_server=5`, `discovery_range_item=3`) | `syslog_transaction` (`2`), `syslog` (`4`), `sys_script_execution_history` (`1`) | `syslog` (`ScriptBackgroundCheck` + `*** Script`), `syslog_transaction` (`type=other`), `sys_script_execution_history` | `TRR8FD520.SNOW.F` |

## Candidate-to-Procedure Consolidation

- `P1` + `P2` -> `TRR8FD520.SNOW.A` (REST Table API MID Server & CMDB Discovery): Identical handler (`GET /api/now/table/{table}`) and `syslog_transaction` (`type=rest`) telemetry; none of the tested tables are in `table_denylist`.
- `P3` -> `TRR8FD520.SNOW.B` (REST Batch API Discovery)
- `P4` -> `TRR8FD520.SNOW.C` (GraphQL API Discovery)
- `P5` -> `TRR8FD520.SNOW.D` (URL List Export Processor Discovery)
- `P6` -> `TRR8FD520.SNOW.E` (Direct SOAP Web Service Discovery)
- `P7` -> `TRR8FD520.SNOW.F` (Server-Side Background Script Discovery)
