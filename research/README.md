# Research Index

Technique Research Reports (TRRs) staged in this repository. Local staging IDs use collision-free 6-character hex short GUIDs (`TRR<6HEX>`, generated via `python3 tools/trr_lint.py --new-id`) and are remapped automatically to `TRR0000` when exported for `tired-labs/techniques`.

## Lifecycle Statuses

- **`hypothesized`**: Stage 1 complete — background research, MECE candidate procedures (`P1..Pn`), theorized telemetry, and Atomic Red Team validation tests are ready for lab execution.
- **`tested`**: Empirical telemetry captured in local `telemetry/` and reconciled in `worklog/telemetry-analysis.md`.
- **`assembled`**: Overlapping candidates consolidated into canonical procedures (`A`, `B`, ...), Arrows.app DDMs rendered, and `README.md` passing `tools/trr_lint.py`.
- **`staged`**: Clean upstream bundles generated via `tools/stage_upstream.py`.

## Reports

| ID | Technique | Platform | External IDs | Status | Procedures / Candidates | Atomics |
| --- | --- | --- | --- | --- | --- | --- |
| `TRR013EE1` | [Data from Information Repositories (ServiceNow)](trr013ee1/snow/README.md) | ServiceNow (`snow`) | `T1213` | `assembled` | 10 procedures (`A`–`J`, from `P1`–`P11`) | [`atomics/T1213/T1213.yaml`](../atomics/T1213/T1213.yaml) |
| `TRR6AEB22` | [Server-Side Script Execution (ServiceNow)](trr6aeb22/snow/README.md) | ServiceNow (`snow`) | `T1059.007` | `assembled` | 13 procedures (`A`–`M`, from `P1`–`P13`) | [`atomics/T1059.007/T1059.007.yaml`](../atomics/T1059.007/T1059.007.yaml) |
