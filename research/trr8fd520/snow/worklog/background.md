# Background Research: TRR8FD520 — Remote System Discovery (ServiceNow)

- **Local ID**: `TRR8FD520`
- **External ID(s)**: `T1018` (Remote System Discovery)
- **Product / Platform**: ServiceNow (`snow`)
- **Primary Reference**: [Writing TRRs for TSI — Thriving Defense](https://thrivingdefense.com/methodology/Writing-TRRs-for-TSI); [MDSec: Exploring ServiceNow for Red Team Operations](https://www.mdsec.co.uk/2023/02/exploring-servicenow-for-red-team-operations/)

## Architectural Context

In ServiceNow, enterprise on-premises and cloud infrastructure connects back to the SaaS control plane primarily through **MID (Management, Instrumentation, and Discovery) Servers** and the **Configuration Management Database (CMDB)**:

- **MID Server control-plane tables**:
  - `ecc_agent`: Registered MID Server hosts (`name`, `host_name`, `ip_address`, `os_version`, `status`, `validated`, `router_ip_address`, `version`).
  - `ecc_agent_status`: Last refresh/heartbeat metrics (`agent`, `last_refreshed`, `status`).
  - `ecc_agent_capability` / `ecc_agent_capability_m2m`: Protocols and scopes each MID Server is authorized to bridge (SSH, PowerShell, WMI, SNMP, Kubernetes, JDBC, Cloud).
  - `ecc_agent_property`: MID Server configuration properties (`name`, `value`, `ecc_agent`).
  - `ecc_agent_cluster` / `ecc_agent_ip_range`: Failover clusters and internal IP ranges assigned to each MID Server for scanning.
- **CMDB & Discovery scope tables**:
  - `cmdb_ci_server` / `cmdb_ci_computer` / `cmdb_ci_network_adapter`: Discovered servers, OS versions, FQDNs, MAC/IP addresses.
  - `discovery_range_item` / `discovery_schedule`: Internal IP subnets/CIDRs and scanning schedules configured for Discovery.
  - `ecc_queue`: Live command/probe queue payloads identifying active MID Server hosts (`agent` = `mid.server.<name>`) and target hosts (`source` IP/hostname).

Discovering MID Servers and CMDB targets lets an adversary map internal network topology, select targets for lateral movement via MID Server probe execution (`T1059`), and identify internal network segments bridged by Trusted Service Infrastructure (TSI).
