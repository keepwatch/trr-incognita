# Documentation & Workflow TODOs

Tracked follow-up items surfaced during TRR reviews.

## 1. Dedicated TRR for ServiceNow Server-Side Script Execution (`TRR6AEB22` / `T1059.007`)

- **Status**: Stage 2 (`assembled`) complete under [`research/trr6aeb22/snow/README.md`](../research/trr6aeb22/snow/README.md) (13 canonical procedures `A`–`M` with rendered DDMs and empirically validated tests in [`atomics/T1059.007/T1059.007.yaml`](../atomics/T1059.007/T1059.007.yaml)).
- **Goal**: Author a standalone ServiceNow TRR covering arbitrary server-side Glide JavaScript execution vectors referenced across multiple techniques (e.g., MDSec's ServiceNow research):
  - Background Scripts (`POST /sys.scripts.do`)
  - Fix Scripts (`sys_script_fix`)
  - Scheduled Script Executions (`sysauto_script`) and direct `sys_trigger`
  - Business Rules (`sys_script`), Script Includes (`sys_script_include`), and UI Actions (`sys_ui_action`)
  - Scripted REST APIs (`sys_ws_operation`), legacy Processors (`sys_processor` — verified blocked `403` on Brazil), Service Portal Widgets (`sp_widget`), Flow Designer Script Steps, Script Actions (`sysevent_script_action`), Transform Maps (`sys_transform_map`), and Catalog/User Criteria scripts
  - Report / encoded-query `javascript:` filter evaluations and Dynamic Filter Options (`sys_filter_option_dynamic`)
- **Follow-up links**: `TRR013EE1.SNOW.J` now links directly to `research/trr6aeb22/snow/README.md`. Remaining cross-branch work: link dependent TRRs on other branches (such as `TRR8C35E7.SNOW.B`) once merged, and run `tools/stage_upstream.py TRR6AEB22` when ready for upstream PRs.

## 2. Obsidian Vault Organization & Cross-Linking Exploration

- **Goal**: Explore adopting an Obsidian-compatible workspace layout to organize and cross-link TRRs, cross-cutting prerequisite techniques, platform telemetry references (`docs/platforms/`), and defensive controls (`controls/`).
- **Design questions to resolve**:
  - Link format: How to balance Obsidian wikilinks (`[[...]]`) vs. standard Markdown relative/reference-style links so `tools/trr_lint.py` and GitHub rendering both stay clean.
  - Metadata: Whether YAML frontmatter/properties or Obsidian Bases (`.base`) views can replace or complement `research/index.json` without breaking existing tooling.
  - Upstream compatibility: How `tools/stage_upstream.py` should strip or rewrite Obsidian-only syntax, frontmatter, and local cross-repo links when generating PR bundles for `tired-labs/techniques` and `redcanaryco/atomic-red-team`.

## 3. Retroactive Style Guide Alignment Across TRR Branches

- **Goal**: Audit and update existing ServiceNow TRR branches against [`docs/TRR-STYLE-GUIDE.md`](TRR-STYLE-GUIDE.md) to:
  - Clean up DDM nodes (drop generic `output_length` and unexplained parentheticals; use `No Native Telemetry` with empty `properties` instead of listing absent tables).
  - Deduplicate platform-wide telemetry descriptions and opt-in debug flag prose into `docs/platforms/servicenow.md`, `controls/servicenow/DEFENSIVE_RECOMMENDATIONS.md`, and `controls/servicenow/INGESTION.md`.
  - Replace negative telemetry prose (*"produce zero entries in..."*) with a `### Telemetry Coverage Summary` table under `## Procedures`.
  - Reference the planned script-execution TRR where server-side script execution is reused.
- **Branches to review**:
  - `snow-t1018`
  - `snow-t1053`
  - `snow-t1069-003`
  - `snow-t1087-004`
  - `snow-t1098-003`
  - `snow-t1136-003`
  - `snow-t1526`
  - `snow-t1546`
  - `snow-t1552`
  - `snow-t1556-009`
  - `snow-t1685`
