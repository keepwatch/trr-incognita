---
name: trr-hypothesize
description: >-
  Stage 1 of the research-test-detect workflow: research a technique x product pair,
  propose MECE candidate procedures (P1..Pn), theorize expected telemetry, and build
  Atomic Red Team-formatted validation tests ready for external execution. Use when
  starting a new Technique Research Report (TRR) or adding new candidate tests before
  lab execution.
---

# Stage 1: Hypothesize & Build Tests

Turn a **technique × product** pair into a structured hypothesis set and runnable Atomic Red Team (ART) validation tests. Stop cleanly at the execution boundary—do **not** assign final procedure letters (`A/B/C`), draw final DDMs, or assemble the final TRR until real telemetry has been collected.

## Inputs

- Target technique (e.g., MITRE ATT&CK ID `T1213` or a platform-native behavior)
- Target product and platform code from `platforms.json` (e.g., ServiceNow / `snow`)
- Fresh 6-hex short-GUID local TRR ID generated via `python3 tools/trr_lint.py --new-id` (e.g., `TRR013EE1`)

## Process

### 1. Gather Prior Art & Product Background
Investigate primary sources before proposing procedures:
- **MITRE ATT&CK** page for the technique (and sub-techniques) to establish scope and boundaries.
- **Existing TRRs** (e.g., TIRED Labs library) for analogous techniques on other SaaS/OS platforms to borrow structural framing.
- **Red team reports & security research** (e.g., MDSec, vendor advisories, offensive blogs) showing real-world abuse paths on the product.
- **Product architecture & logging documentation** (check `docs/platforms/<product>.md` if present): APIs, UI processors, scripting/automation engines, RBAC/ACL controls, and native telemetry tables/streams (noting default-on vs. opt-in logging).

Record sourced findings in `research/trr<6hex>/<platform>/worklog/background.md`. Separate documented facts (with links/titles) from inferences marked `[?]`.

### 2. Propose MECE Candidate Procedures (`P1..Pn`)
Enumerate all realistic ways an adversary can execute the technique on this product, grouped into **mutually exclusive, collectively exhaustive (MECE)** candidate procedures:
- Partition by **distinct architectural execution surface / backend path** (e.g., REST Table API vs. URL export processor vs. Service Portal widget vs. server-side script vs. scheduled export set), not by interchangeable client tools (`curl` vs. Python `requests` hitting the same endpoint are the same candidate).
- Explicitly note **out-of-scope** paths (e.g., host-side compromise or a different ATT&CK technique) and **overlap hypotheses** (candidates you suspect might collapse to the same backend handler/telemetry once tested).
- Document required roles/privileges and prerequisites per candidate.

### 3. Theorize Expected Telemetry
For each candidate (`P1..Pn`), hypothesize:
- Which native logs, audit tables, or external telemetry streams should record the activity.
- Exact expected fields/endpoints/event names (marking unverified guesses `[?]`).
- Likely observability gaps or default-off logging traps.
- What empirical difference in telemetry would confirm two candidates are **distinct** vs. **equivalent** (should merge in Stage 2).

Save steps 2–3 in `research/trr<6hex>/<platform>/worklog/hypotheses.md` (starting from `research/templates/HYPOTHESES-TEMPLATE.md`).

### 4. Build Atomic Red Team Validation Tests
Create ART-formatted tests covering every candidate procedure:
- Path: `atomics/<ATT&CK-ID>/<ATT&CK-ID>.yaml` plus helper scripts under `atomics/<ATT&CK-ID>/src/` when needed.
- Follow the ART schema (`attack_technique`, `display_name`, `atomic_tests[]` with `supported_platforms`, `input_arguments`, `dependency_executor_name`/`dependencies` or `prereq_command`, `executor`, `cleanup_command`).
- Use **safe, non-destructive fixtures** (e.g., synthetic test records/articles or read-only queries against a designated target) and placeholder defaults (`https://dev00000.service-now.com`, `example.com`). Never hardcode real tenant URLs or credentials.
- Map each candidate (`P1..Pn`) to its ART test name, expected telemetry tables to collect, and any manual UI/browser steps in `research/trr<6hex>/<platform>/worklog/test-manifest.json`.
- Create `research/trr<6hex>/<platform>/telemetry/.gitkeep` as the drop location for captured logs.

### 5. Register & Validate
- Add or update the entry in `research/index.json` with `"status": "hypothesized"`, and regenerate `research/README.md` with `python3 tools/trr_status.py --fetch --write-md`.
- Run `python3 tools/art_lint.py` and fix all errors.

## Exit Handoff

Present the operator with:
1. Summary of the MECE candidate procedures (`P1..Pn`) and key open telemetry questions (`[?]`).
2. Exact execution prerequisites (roles, test fixture setup, environment variables / `input_arguments`).
3. Which telemetry sources/tables to export into `research/trr<6hex>/<platform>/telemetry/<candidate>/` after running each test.
