# TRR Style Guide

Conventions for authoring Technique Research Reports (TRRs) and Detection Data Models (DDMs) in `research-test-detect`, combining TIRED Labs upstream formatting rules (enforced by `tools/trr_lint.py`) with local authoring principles to keep reports concise, maintainable, and consistent across techniques.

## 1. Formatting & Linting Baseline

These rules are enforced offline by `python3 tools/trr_lint.py`:

- **Required H2 sections (in order)**: `## Metadata`, `## Technique Overview`, `## Technical Background`, `## Procedures`, `## Available Emulation Tests`, `## References`.
- **Metadata table**: Include `ID`, `External IDs`, `Tactics`, `Platforms`, and `Contributors`. Local IDs use `TRR<6HEX>` (remapped to `TRR0000` when staged upstream).
- **80-character line wrapping**: Wrap prose and list lines at 80 characters (tables, headings, fenced code blocks, image embeds, link definitions, and unbreakable long URLs are exempt).
- **Reference-style links only**: In prose, use `[text][ref]` with definitions collected under `## References`. Do not use inline `[text](http...)` URL links or bare `<http...>` autolinks.
- **List formatting**: Use `-` (not `*`) for unordered lists. Number ordered lists sequentially (`1.`, `2.`, `3.`).
- **Asset naming**: Keep filenames under `ddms/` and `images/` lowercase with underscores (`trr013ee1_snow_a.json`, `trr013ee1_snow_a.png`).

## 2. Single Source of Truth (No Platform-Wide Duplication)

- Place platform-wide reference material in **one central location**, not repeated across individual TRRs:
  - Architecture, data model primitives, and telemetry table schemas: `docs/platforms/<plat>.md`
  - Hardening, privacy-preserving pipeline scrubbing, `glide.parameter.dump.table_denylist` anatomy, opt-in JVM debug flag behavior, and cross-technique detection patterns: `controls/<plat>/DEFENSIVE_RECOMMENDATIONS.md`
  - Log ingestion architecture and collection guidance: `controls/<plat>/INGESTION.md`
- Keep each TRR's `## Technical Background` scoped to **technique-specific behavior** (for example, how `attachment.read` differs between REST and legacy endpoints on `T1213`). Summarize the essence in a line or two and link to the central reference doc as the primary source of truth.
- Where a procedure has a directly relevant preventive control in `DEFENSIVE_RECOMMENDATIONS.md` (for example, restricting the Batch REST API or GraphQL API), mention it briefly in the procedure narrative and link to the corresponding section.
- **Upstream staging note**: `tools/stage_upstream.py` automatically rewrites local repository-relative reference links (outside `ddms/` and `images/`, such as `controls/`, `docs/`, and `atomics/`) to `https://github.com/keepwatch/trr-incognita/blob/main/...` (or `tree/` for directories; overridable via `--repo-url` and `--repo-branch`). Always use reference-style links for local files so they are rewritten cleanly.

## 3. Reference Cross-Cutting Techniques Instead of Duplicating Procedures

- When a procedure relies on a broader prerequisite technique with many execution vectors (for example, arbitrary server-side Glide JavaScript execution in ServiceNow), **do not** enumerate all execution paths or reproduce its full DDM inside every downstream TRR.
- Instead, track or author a dedicated TRR for the prerequisite technique and reference it from the downstream procedure.
- Model only what is **unique to the current technique** inside the downstream TRR (for example, whether a `GlideRecord` table read executed from an arbitrary script emits native read telemetry or is invisible at the table layer).

## 4. DDM Minimalism & TIRED Labs Spirit

Every Detection Data Model (`ddms/*.json`) should reflect the **Essential, Immutable, Observable** inclusion test cleanly:

- **Nodes**: Represent essential, immutable operations named as generic **Action Object** verbs (e.g., `Query Table via REST API`, `Emit Attachment Read Event`). Drop optional prep/recon steps and attacker-controlled choices.
- **Pill `labels`**: Identify the exact telemetry data source where the operation is recorded (e.g., `syslog_transaction`, `sysevent`, `syslog`, `sys_audit`). For unlogged operations, use a single clean label: `No Native Telemetry` (do not invent variant labels like `Unlogged Event` or `Unlogged Export Audit` unless clarifying a cross-TRR reference).
- **`properties`**: Include only concise, self-explanatory, detection-relevant immutable attributes (such as `type`, `url`, `name`, `source`, `tablename`, `fieldname`, `api_path`, `auth`, `role`).
  - **Exclude generic non-detection metrics**: Omit fields like `output_length: response bytes` unless a *specific value* is itself a detection signal (for example, `output_length: 0` indicating a silent `HTTP 403` ACL denial on Table API).
  - **Exclude unexplained lab-specific parentheticals**: Do not include notes like `(kept on incident)` that only make sense after reading surrounding prose.
  - **Do not list absent data sources on unlogged nodes**: Avoid cluttering grey/unlogged nodes with `sys_audit: 0 rows`, `kb_use: bypassed`, `sysevent: none`, or `child_txn: 0 rows`. Leave `properties: {}` on `No Native Telemetry` nodes and report which tables omit events in the `Telemetry Coverage Summary` table instead.

## 5. Telemetry Coverage Summary Table Over Negative Prose

- Avoid repetitive, hard-to-read prose sentences listing every telemetry table that produces zero entries (e.g., *"and produce zero entries in `sys_export_set_log`, `kb_use`, and `sys_audit`"*).
- Keep procedure narratives focused on **positive, procedure-discriminating telemetry observations** (for example, *"`?JSONv2` emits `type=json` whereas `?CSV` and `?XML` emit `type=export`"*).
- Place a single `### Telemetry Coverage Summary` matrix at the end of `## Procedures` summarizing which telemetry sources fire (`Yes`, `Opt-in`, `Conditional`, `No`, etc.) for each canonical procedure in the report.
