# Detections (v2 Placeholder)

This folder is reserved for future detection engineering artifacts (such as Sigma rules, platform-native queries, and recorded telemetry validation cases) derived from finalized Technique Research Reports (TRRs) and Detection Data Models (DDMs) in [`research/`](../research/).

## Planned Integration with the Research Workflow

In v1, this repository focuses on **test-first empirical research**:
1. Hypothesizing MECE candidate procedures and building Atomic Red Team validation tests (`atomics/`).
2. Analyzing empirical telemetry, consolidating procedures, authoring DDMs, and assembling TIRED Labs TRRs (`research/`).

Once a TRR reaches `assembled` status with empirically verified DDMs and sanitized telemetry schemas, v2 will add:
- Chokepoint-first Sigma rules under `detections/sigma/<ATT&CK-ID>/` referencing canonical procedure IDs (`TRR9NNN.<PLAT>.<LETTER>`).
- Sanitized positive and near-miss telemetry test cases mapped to each rule.
- Offline validation against `pySigma` and upstream staging guidance for `SigmaHQ/sigma`.
