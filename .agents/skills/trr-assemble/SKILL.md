---
name: trr-assemble
description: >-
  Stage 2 of the research-test-detect workflow: analyze empirical telemetry from
  executed Atomic Red Team tests, merge overlapping candidate procedures into
  canonical TRR procedures (A/B/C), build and render Arrows.app DDMs, assemble the
  TIRED Labs TRR, lint, and stage upstream PR bundles. Use after lab execution logs
  are available in telemetry/.
---

# Stage 2: Analyze, Consolidate & Assemble

Convert empirical telemetry from executed candidate tests into canonical procedures, grounded Detection Data Models (DDMs), a lint-clean Technique Research Report (TRR), and upstream-ready bundles.

## Prerequisites

- Stage 1 artifacts exist under `research/trr<6hex>/<platform>/worklog/` and `atomics/<ATT&CK-ID>/`.
- Raw telemetry exports or structured test run observations have been placed in `research/trr<6hex>/<platform>/telemetry/` (local, gitignored).

## Process

### 1. Analyze Resulting Telemetry
Inspect the captured telemetry for every executed candidate (`P1..Pn`) and record sanitized findings in `research/trr<6hex>/<platform>/worklog/telemetry-analysis.md` (starting from `research/templates/TELEMETRY-ANALYSIS-TEMPLATE.md`):
- Reconcile every `[?]` item from `worklog/hypotheses.md` against observed logs.
- Record exact observed table/log names, event types, URL patterns, key fields, and confirmed blind spots (using sanitized values only—never paste real tenant URLs, cookies, or tokens).
- Note any candidate that failed to execute or required unexpected roles/config, and whether the ART test needs adjustment.

### 2. Consolidate Overlapping Procedures
Decide the canonical procedure set (`TRR<6HEX>.<PLAT>.A`, `B`, `C`, ...):
- **Merge** candidates that traverse the same essential-operation chain and emit equivalent underlying telemetry (even if invoked via different clients, URL formats, or UI wrappers). Document the merged aliases in the procedure narrative and record the exact rationale in the merge table of `worklog/telemetry-analysis.md`.
- **Keep separate** procedures that diverge at an **essential, immutable** operation (different backend handler, different privilege/control boundary, or genuinely distinct telemetry surface).
- Update `atomics/<ATT&CK-ID>/<ATT&CK-ID>.yaml` if telemetry analysis revealed test defects, redundant tests to consolidate, or clearer descriptions.

### 3. Build & Render Detection Data Models (DDMs)
Author one Arrows.app JSON file per canonical procedure under `research/trr<6hex>/<platform>/ddms/trr<6hex>_<plat>_<letter>.json` (starting from `research/templates/ddm-template.json`):
- Apply the **Inclusion Test** to every node: **Essential** + **Immutable** + **Observable**. Drop optional prep steps and attacker-controlled tangential details.
- Name nodes as generic **Action Object** verbs (e.g., `Authenticate Session`, `Query Table Records`, `Stream Attachment Chunks`).
- Attach observed telemetry sources as node pill `labels` and only concise, detection-relevant immutable attributes as `properties` (omit generic metrics like `output_length` unless a specific value is a detection signal). Mark unlogged operations with `labels: ["No Native Telemetry"]` and `properties: {}` — do not list absent data sources on the node. See [`docs/TRR-STYLE-GUIDE.md`](../../../docs/TRR-STYLE-GUIDE.md).
- Choose **Master DDM** (shared graph with `#f44e3b` red arrows highlighting the active procedure) when procedures share most operations, or **Separate DDMs** when execution paths are largely independent.
- Render PNGs beside each JSON:
  ```bash
  python3 tools/render_ddm.py research/trr<6hex>/<platform>/ddms/*.json
  ```

### 4. Assemble the TRR
Write `research/trr<6hex>/<platform>/README.md` from `research/templates/TRR-TEMPLATE.md`:
- Populate `Contributors` in the Metadata table from `python3 tools/setup_contributor.py --show` (if unconfigured, ask the operator to run `python3 tools/setup_contributor.py` rather than leaving a placeholder).
- Keep prose concise, technical, and **discipline-neutral** (facts and mechanics only—no SIEM queries, thresholds, or playbooks).
- Follow TIRED Labs structure (`Metadata`, optional `Scope Statement`, `Technique Overview`, `Technical Background`, `Procedures`, `Available Emulation Tests`, `References`).
- Follow [`docs/TRR-STYLE-GUIDE.md`](../../../docs/TRR-STYLE-GUIDE.md) conventions: 80-character wrapped prose, reference-style links (`[text][ref]`), `-` bullets, sequential `1. 2. 3.` lists, lowercase underscore asset filenames, single-source-of-truth links to central platform/controls docs, and a `### Telemetry Coverage Summary` matrix at the end of `## Procedures` instead of negative telemetry prose.
- Link every canonical procedure in `## Available Emulation Tests` to its paired ART test(s).

### 5. Lint, Index & Stage Upstream
1. Update `research/index.json` (`"status": "assembled"`, canonical `procedures`, `candidate_map`, and optional `upstream` metadata) and regenerate `research/README.md` with `python3 tools/trr_status.py --fetch --write-md`.
2. Run all offline validators until zero errors remain:
   ```bash
   python3 tools/trr_lint.py
   python3 tools/art_lint.py
   ```
3. Leave the completed TRR on its feature branch (pending human review) until the operator confirms and merges it into `main`. Keep `atomics/<ATT&CK-ID>/` in this repo as an ART-compatible emulation directory.
4. Once confirmed on `main` (or with `--working-tree` for a local preview), cut an isolated `tired-labs/techniques` snapshot:
   ```bash
   python3 tools/stage_upstream.py TRR<6HEX>
   ```
   After staging or opening/merging an upstream PR, update `upstream` metadata in `research/index.json` and re-run `python3 tools/trr_status.py --fetch --write-md`. Review the per-TRR snapshot under `upstream/<trr_id>/` and hand off to the human operator per `UPSTREAM.md`.
