# Stage 1 Hypotheses: <TRR_ID> — <Technique Name> (<Product>)

- **Local ID**: `TRR<6HEX>` *(generate via `python3 tools/trr_lint.py --new-id`)*
- **External ID(s)**: `T####`
- **Product / Platform**: `<Product> (<platform_code>)`
- **Status**: `hypothesized`

## Scope & Boundaries

- **In scope**:
- **Out of scope** (and why):

## MECE Candidate Procedures

Use temporary IDs (`P1..Pn`). Each candidate represents a hypothesized distinct
execution surface, backend handler, or privilege boundary. Overlap hypotheses
are explicitly called out so Stage 2 telemetry analysis can verify whether to
merge or keep separate.

| Candidate | Proposed Name | Execution Surface / Mechanism | Required Privileges | Expected Overlap / Merge Suspect | Paired ART Test |
| --- | --- | --- | --- | --- | --- |
| `P1` | | | | | |

---

## Detailed Candidate Breakdown & Theorized Telemetry

### `P1`: <Candidate Name>

- **Mechanics**:
- **Prerequisites / Privileges**:
- **Theorized Telemetry**:
  - Source 1: `<table/log>` — expected fields: `...` `[?]`
  - Expected blind spots / gaps: `...` `[?]`
- **Distinguishing Signal (Merge Criterion)**: What observed telemetry would prove `P1` is distinct from similar candidates vs. identical to them?

---

## Open Verification Questions (`[?]`)

List the concrete empirical questions that lab execution must answer before Stage 2 consolidation:

1. `[?]` Question 1
2. `[?]` Question 2
