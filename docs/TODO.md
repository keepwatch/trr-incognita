# Documentation & Workflow TODOs

Tracked follow-up items for repository workflows, cross-cutting documentation, and TRR review maintenance. For the live per-product table of confirmed TRRs, draft branches, and prioritized unstarted backlog items, see [`research/README.md`](../research/README.md).

## 1. Cross-Link Server-Side Script Execution TRR Across Dependent Reports

- **Status**: `TRR6AEB22` (`T1059.007`) is merged into `main` under [`research/trr6aeb22/snow/README.md`](../research/trr6aeb22/snow/README.md) (13 canonical procedures `A`–`M` with rendered DDMs, Sigma rules in [`controls/sigma/T1059.007/`](../controls/sigma/T1059.007/), and empirically validated tests in [`atomics/T1059.007/T1059.007.yaml`](../atomics/T1059.007/T1059.007.yaml)).
- **Follow-up links**: `TRR013EE1.SNOW.J` now links directly to `research/trr6aeb22/snow/README.md`. Remaining cross-branch work: link dependent TRRs on other branches (such as `TRR8C35E7.SNOW.B`) directly to `TRR6AEB22` as they are merged into `main`.

## 2. Obsidian Vault Organization & Cross-Linking Exploration

- **Goal**: Explore adopting an Obsidian-compatible workspace layout to organize and cross-link TRRs, cross-cutting prerequisite techniques, platform telemetry references (`docs/platforms/`), and defensive controls (`controls/`).
- **Design questions to resolve**:
  - Link format: How to balance Obsidian wikilinks (`[[...]]`) vs. standard Markdown relative/reference-style links so `tools/trr_lint.py` and GitHub rendering both stay clean.
  - Metadata: Whether YAML frontmatter/properties or Obsidian Bases (`.base`) views can replace or complement `research/index.json` without breaking existing tooling.
  - Upstream compatibility: How `tools/stage_upstream.py` should strip or rewrite Obsidian-only syntax, frontmatter, and local cross-repo links when generating PR bundles for `tired-labs/techniques` and `redcanaryco/atomic-red-team`.

## 3. Retroactive Style Guide Alignment

- **Goal**: Audit and update draft TRR branches (tracked live in [`research/README.md`](../research/README.md)) against [`docs/TRR-STYLE-GUIDE.md`](TRR-STYLE-GUIDE.md) before merging to `main`:
  - Clean up DDM nodes (drop generic `output_length` and unexplained parentheticals; use `No Native Telemetry` with empty `properties` instead of listing absent tables).
  - Deduplicate platform-wide telemetry descriptions and opt-in debug flag prose into `docs/platforms/servicenow.md`, `controls/servicenow/DEFENSIVE_RECOMMENDATIONS.md`, and `controls/servicenow/INGESTION.md`.
  - Replace negative telemetry prose (*"produce zero entries in..."*) with a `### Telemetry Coverage Summary` table under `## Procedures`.
  - Reference `TRR6AEB22` where server-side script execution is reused.

## 4. ServiceNow Attack Path Mapping & Backlog Prioritization

- **Goal**: Map ServiceNow using the Stage 0 workflow ([`.agents/skills/platform-threat-model/SKILL.md`](../.agents/skills/platform-threat-model/SKILL.md)), import prioritized items into [`research/backlog.json`](../research/backlog.json) (`High` / `Medium` / `Low`), and regenerate [`research/README.md`](../research/README.md) with `python3 tools/trr_status.py --fetch --write-md`.

## 5. Confluence (`confluence`) Temporary Node ID Replacement

- **Reference & Attack Map**: Start with [`docs/platforms/confluence-attack-graph.html`](platforms/confluence-attack-graph.html) and [`docs/platforms/confluence.md`](platforms/confluence.md).
- **Live Backlog**: Tracked in [`research/backlog.json`](../research/backlog.json) and rendered in [`research/README.md`](../research/README.md#confluence-confluence).
- **Maintenance**: Replace temporary node IDs (`EF1`, `C1`, `EX1`, `DE5`, etc.) with canonical `TRR<6HEX>` IDs in `docs/platforms/confluence.md`, `docs/platforms/confluence-attack-graph.html`, and `research/backlog.json` as each TRR enters Stage 1 (`trr-hypothesize`).

## 6. Map Defensive Recommendations & Live Posture Checker to Insomnia

- **Current state**: `.github/workflows/pages.yml` builds and publishes the Insomnia dashboard at `/insomnia/` using `tools/build_insomnia_index.py` (TRR library + Sigma `opportunity` records).
- **Next step**: Add a machine-readable control-telemetry matrix (`controls/<plat>/controls-matrix.json`) and live read-only posture checker (`tools/snow_posture_check.py`) that maps preventive hardening controls, telemetry prerequisites (`glide.parameter.dump.table_denylist`, LES, API gateway), Sigma rules, and ART validation outcomes—flagging blind rules and emitting private Insomnia `coverage` / `gap` indexes.
