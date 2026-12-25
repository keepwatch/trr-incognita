# Documentation & Workflow TODOs

Tracked follow-up items for repository workflows, cross-cutting documentation, and TRR review maintenance. For the live per-product table of confirmed TRRs, draft branches, and prioritized unstarted backlog items, see [`research/README.md`](../research/README.md).

## 1. Cross-Link Server-Side Script Execution TRR Across Dependent Reports

- **Status**: Drafted as `TRR6AEB22` (`T1059.007`) on branch `snow-t1059-007` (pending review and merge into `main`).
- **Follow-up links**: Once `TRR6AEB22` is merged into `main`, link `TRR013EE1.SNOW.J` and any other dependent TRRs (such as `TRR8C35E7.SNOW.B`) directly to it, keeping each downstream TRR focused only on its technique-specific impact and observability.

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

- **Goal**: Import the ServiceNow attack path mapping (once available) into [`research/backlog.json`](../research/backlog.json), rank all unstarted and active items (`High` / `Medium` / `Low`), and regenerate [`research/README.md`](../research/README.md) with `python3 tools/trr_status.py --fetch --write-md`.
