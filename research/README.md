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
| TBD | `TRR6AEB22` | `T1059.007` | Server-Side Script Execution (ServiceNow) | `assembled` | branch `snow-t1059-007` | - |
| TBD | - | `T1069.003` | Permission Groups Discovery: Cloud Groups | `unstarted` | backlog | - |
| TBD | - | `T1087.004` | Account Discovery: Cloud Account | `unstarted` | backlog | - |
| TBD | `TRR3A7ACE` | `T1098.003` | Account Manipulation: Additional Cloud Roles (ServiceNow) | `assembled` | branch `snow-t1098-003` | - |
| TBD | - | `T1136.003` | Create Account: Cloud Account | `unstarted` | backlog | - |
| TBD | `TRR013EE1` | `T1213` | [Data from Information Repositories (ServiceNow)](trr013ee1/snow/README.md) | `staged` | `main` (pending update: `snow-t1059-007`) | [PR #53](https://github.com/tired-labs/techniques/pull/53) (`pr_open`) |
| TBD | - | `T1526` | Cloud Service Discovery | `unstarted` | backlog | - |
| TBD | - | `T1546` | Event Triggered Execution | `unstarted` | backlog | - |
| TBD | `TRR22BC53` | `T1552` | Unsecured Credentials (ServiceNow) | `assembled` | branch `snow-t1552` | - |
| TBD | - | `T1556.009` | Modify Authentication Process: Conditional Access Policies | `unstarted` | backlog | - |
| TBD | `TRR8C35E7` | `T1685` | Disable or Modify Tools: Clear Activity History and Audit Suppression (ServiceNow) | `assembled` | branch `snow-t1685` | - |

## Confluence (`confluence`)

| Priority | ID | ATT&CK | Technique | Stage | Review Status | Upstream |
| --- | --- | --- | --- | --- | --- | --- |
| - | - | - | _No TRRs or backlog items yet._ | - | - | - |

## Adding a New Product / DPM

1. Add the product's short platform code and display name to [`platforms.json`](../platforms.json) (set `upstream_registered: false` if not yet in `tired-labs/techniques`).
2. Add unstarted items to [`backlog.json`](backlog.json) using that platform code (optionally add the code to `always_show_platforms` to render an empty table before items exist).
3. Run `python3 tools/trr_status.py --fetch --write-md` to regenerate this page.
