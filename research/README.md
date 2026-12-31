# Research Index & TRR Tracker

Central tracker of Technique Research Reports (TRRs) across confirmed (`main`), pending review (draft branches), and prioritized unstarted backlog items (`research/backlog.json`).

Local IDs use collision-free 6-character hex short GUIDs (`TRR<6HEX>`, generated via `python3 tools/trr_lint.py --new-id`) and are remapped automatically to `TRR0000` when cutting an isolated snapshot for `tired-labs/techniques` via `python3 tools/stage_upstream.py TRR<6HEX>`.

- **Branch = pending human review**, **`main` = confirmed / approved**.
- **New contributor?** Start with [`docs/GETTING_STARTED.md`](../docs/GETTING_STARTED.md).
- **Regenerate this file**: `python3 tools/trr_status.py --fetch --write-md`
- **Workflow & docs TODOs**: see [`docs/TODO.md`](../docs/TODO.md).

## Lifecycle Statuses

- **`unstarted`**: Prioritized or tracked in [`backlog.json`](backlog.json); no research branch created yet (open to pick up).
- **`hypothesized`**: Stage 1 complete — background research, MECE candidate procedures (`P1..Pn`), theorized telemetry, and Atomic Red Team validation tests are ready for lab execution.
- **`tested`**: Empirical telemetry captured in local `telemetry/` and reconciled in `worklog/telemetry-analysis.md`.
- **`assembled`**: Overlapping candidates consolidated into canonical procedures (`A`, `B`, ...), Arrows.app DDMs rendered, and `README.md` passing `tools/trr_lint.py`.
- **`staged`**: Isolated `tired-labs/techniques` snapshot generated via `tools/stage_upstream.py`.

## ServiceNow (`snow`)

| Priority | ID | ATT&CK | Technique | Stage | Review Status | Upstream |
| --- | --- | --- | --- | --- | --- | --- |
| TBD | `TRR8FD520` | `T1018` | Remote System Discovery (ServiceNow) | `assembled` | branch `snow-t1018` | - |
| TBD | - | `T1053` | Scheduled Task/Job | `unstarted` | backlog | - |
| TBD | `TRR6AEB22` | `T1059.007` | [Server-Side Script Execution (ServiceNow)](trr6aeb22/snow/README.md) | `staged` | `main` | `not_submitted` |
| TBD | - | `T1069.003` | Permission Groups Discovery: Cloud Groups | `unstarted` | backlog | - |
| TBD | - | `T1087.004` | Account Discovery: Cloud Account | `unstarted` | backlog | - |
| TBD | `TRR3A7ACE` | `T1098.003` | Account Manipulation: Additional Cloud Roles (ServiceNow) | `assembled` | branch `snow-t1098-003` | - |
| TBD | - | `T1136.003` | Create Account: Cloud Account | `unstarted` | backlog | - |
| TBD | `TRR013EE1` | `T1213` | [Data from Information Repositories (ServiceNow)](trr013ee1/snow/README.md) | `staged` | `main` | [PR #53](https://github.com/tired-labs/techniques/pull/53) (`pr_open`) |
| TBD | - | `T1526` | Cloud Service Discovery | `unstarted` | backlog | - |
| TBD | - | `T1546` | Event Triggered Execution | `unstarted` | backlog | - |
| TBD | `TRR22BC53` | `T1552` | [Unsecured Credentials (ServiceNow)](trr22bc53/snow/README.md) | `assembled` | `main` | `not_submitted` |
| TBD | - | `T1556.009` | Modify Authentication Process: Conditional Access Policies | `unstarted` | backlog | - |
| TBD | `TRR8C35E7` | `T1685` | Disable or Modify Tools: Clear Activity History and Audit Suppression (ServiceNow) | `assembled` | branch `snow-t1685` | - |

## Confluence (`confluence`)

| Priority | ID | ATT&CK | Technique | Stage | Review Status | Upstream |
| --- | --- | --- | --- | --- | --- | --- |
| High | - | `T1213.001` | Data from Information Repositories: Confluence — Native Export Staging [C1] | `unstarted` | backlog | - |
| High | - | `T1485` | Data Destruction: Bulk Delete & Trash / Version Purge [IM1] | `unstarted` | backlog | - |
| High | - | `T1562` | Impair Defenses: Public Link & Anonymous Access Exposure [DE5] | `unstarted` | backlog | - |
| High | - | - | Confluence Automation Rule Execution [EX1] (Execution — Candidate New ATT&CK Technique) | `unstarted` | backlog | - |
| High | - | - | Direct API / UI Data Pull [EF1] (Exfiltration — Candidate New ATT&CK Technique) | `unstarted` | backlog | - |
| Medium | - | `T1098.001` | Account Manipulation: API & Service Account Token Minting [P1] | `unstarted` | backlog | - |
| Medium | - | `T1531` | Account Access Removal: Admin & Space Permission Lockout [DE6] | `unstarted` | backlog | - |
| Medium | - | `T1552.001` | Unsecured Credentials: Secrets in Docs, Attachments & Version History [CA1] | `unstarted` | backlog | - |
| Medium | - | `T1567` | Exfiltration Over Web Service: Outbound Webhook & Rovo URL-Fetch Push [EF4] | `unstarted` | backlog | - |
| Low | - | `T1059`, `T1505` | Plugin / Macro RCE (Data Center) [EX4] | `unstarted` | backlog | - |
| Low | - | - | Forge / Connect / OAuth App Execution [EX2] (Execution — Candidate New ATT&CK Technique) | `unstarted` | backlog | - |
| Low | - | - | Rovo Agent / Prompt Execution [EX3] (Execution — Candidate New ATT&CK Technique) | `unstarted` | backlog | - |

## Adding a New Product / DPM

1. Add the product's short platform code and display name to [`platforms.json`](../platforms.json) (set `upstream_registered: false` if not yet in `tired-labs/techniques`).
2. Add unstarted items to [`backlog.json`](backlog.json) using that platform code (optionally add the code to `always_show_platforms` to render an empty table before items exist).
3. Run `python3 tools/trr_status.py --fetch --write-md` to regenerate this page.
