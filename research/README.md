# Research Index

Confirmed Technique Research Reports (TRRs) merged into `main`. Local IDs use collision-free 6-character hex short GUIDs (`TRR<6HEX>`, generated via `python3 tools/trr_lint.py --new-id`) and are remapped automatically to `TRR0000` when cutting an isolated snapshot for `tired-labs/techniques` via `python3 tools/stage_upstream.py TRR<6HEX>`.

- **Branch = pending human review**, **`main` = confirmed / approved**. Run `python3 tools/trr_status.py --fetch` to view confirmed TRRs on `main` alongside all unmerged branches awaiting review.

## Lifecycle Statuses

- **`hypothesized`**: Stage 1 complete — background research, MECE candidate procedures (`P1..Pn`), theorized telemetry, and Atomic Red Team validation tests are ready for lab execution.
- **`tested`**: Empirical telemetry captured in local `telemetry/` and reconciled in `worklog/telemetry-analysis.md`.
- **`assembled`**: Overlapping candidates consolidated into canonical procedures (`A`, `B`, ...), Arrows.app DDMs rendered, and `README.md` passing `tools/trr_lint.py`.
- **`staged`**: Isolated `tired-labs/techniques` snapshot generated via `tools/stage_upstream.py`.

## Confirmed Reports (`main`)

| ID | Technique | Platform | External IDs | Stage | Upstream (`tired-labs/techniques`) | Procedures / Candidates | Atomics |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `TRR013EE1` | [Data from Information Repositories (ServiceNow)](trr013ee1/snow/README.md) | ServiceNow (`snow`) | `T1213` | `staged` | [PR #53](https://github.com/tired-labs/techniques/pull/53) (`pr_open`) | 10 procedures (`A`–`J`, from `P1`–`P11`) | [`atomics/T1213/T1213.yaml`](../atomics/T1213/T1213.yaml) |
