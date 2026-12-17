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
| `TRR8C35E7` | [Disable or Modify Tools: Clear Activity History and Audit Suppression (ServiceNow)](trr8c35e7/snow/README.md) | ServiceNow (`snow`) | `T1685` | `assembled` | 6 procedures (`A`–`F`, from `P1`–`P8`) | [`atomics/T1685/T1685.yaml`](../atomics/T1685/T1685.yaml) |
