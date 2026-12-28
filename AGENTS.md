# AGENTS.md

Operating guide for AI agents working in `research-test-detect`. Human overview: [`README.md`](README.md).

## Purpose

Produce empirically grounded Technique Research Reports (TRRs) and paired Atomic Red Team (ART) validation tests through a staged workflow split around external test execution:

- **Stage 0 (`platform onboarding`)**: Threat-model a new product/platform as an interactive HTML MITRE ATT&CK attack-path graph (`docs/platforms/<platform>-attack-graph.html`), register the platform in `platforms.json`, create `docs/platforms/<platform>.md`, and populate a prioritized 1-to-1 TRR backlog in `research/backlog.json` (`python3 tools/trr_status.py --fetch --write-md`). → Load [`.agents/skills/platform-threat-model/SKILL.md`](.agents/skills/platform-threat-model/SKILL.md).
- **Stage 1 (`hypothesized`)**: Research a technique × product pair, propose MECE candidate procedures (`P1..Pn`), theorize expected telemetry, and build ART validation tests. → Load [`.agents/skills/trr-hypothesize/SKILL.md`](.agents/skills/trr-hypothesize/SKILL.md).
- **Execution boundary**: A human or separate harness runs the ART tests in an authorized test environment and drops captured logs into `research/trr<6hex>/<platform>/telemetry/<candidate>/`.
- **Stage 2 (`tested` → `assembled` → `staged`)**: Analyze observed telemetry, merge overlapping candidates into canonical procedures (`TRR<6HEX>.PLAT.A/B/...`), build Arrows.app DDMs, assemble the TRR, lint cleanly, and stage upstream PR bundles. → Load [`.agents/skills/trr-assemble/SKILL.md`](.agents/skills/trr-assemble/SKILL.md).

## Analytical Invariants

Follow these invariants rather than treating any template as a rigid script:

1. **Procedures are distinct essential-operation paths, not tools.** Two tools, clients, or wrappers that execute the same underlying server/OS mechanism and produce equivalent telemetry are the **same procedure**. Use temporary IDs (`P1`, `P2`, ...) before testing so consolidation after execution is lossless and explicit.
2. **Candidate procedures must be MECE.** Mutually exclusive (each candidate targets a distinct hypothesized backend path, interface, or privilege boundary) and collectively exhaustive (cover all realistic ways an adversary executes the technique on the target product, including uncommon or legacy paths).
3. **DDM Inclusion Test (Essential, Immutable, Observable).** Every operation node in a finalized DDM must be:
   - **Essential**: required for the procedure to succeed (exclude optional prep/recon).
   - **Immutable**: forced by the product's architecture, not attacker-controlled (exclude tool names, flags, filenames, encoding, delivery choices).
   - **Observable**: visible to some telemetry source (even if opt-in or not enabled by default; document gaps explicitly).
4. **Separate source, inference, and lab proof.** Cite primary documentation, red team write-ups, or prior TRRs for technical claims. Tag unverified theoretical claims `[?]`. Never present theorized telemetry as observed fact; Stage 2 replaces `[?]` with empirical evidence from `telemetry/`.
5. **Discipline-neutral TRR prose.** TRRs document how a technique works and what telemetry it generates as technical fact ("this request writes a record to `syslog_transaction`"), never as SIEM rules, alert thresholds, or response playbooks.
6. **Safe, parameterized, cleanable ART tests.** Parameterize instance URLs, credentials, and target records via `input_arguments` (using placeholder defaults like `https://dev00000.service-now.com` or `example.com`). Prefer read-only or harmless synthetic test fixtures; include `cleanup_command` whenever state is modified. Never hardcode real tenant names, tokens, or secrets.

## Conventions

- **Local TRR IDs**: Collision-free 6-character hex short GUIDs (`TRR<6HEX>`, e.g., `TRR013EE1`, folder `trr013ee1/`), generated via `python3 tools/trr_lint.py --new-id`. Automatically remapped to `TRR0000` when staged for `tired-labs/techniques`.
- **Platform codes**: Defined in [`platforms.json`](platforms.json) (e.g., `snow` for ServiceNow, `win`, `lin`, `aws`, `azr`, `gcp`, `k8s`).
- **Canonical Procedure IDs**: `TRR<6HEX>.<PLATFORM>.<LETTER>` (e.g., `TRR013EE1.SNOW.A`), assigned only in Stage 2 after telemetry consolidation.
- **Lifecycle statuses** in `research/index.json`:
  - `hypothesized` — Stage 1 complete (worklog + ART tests ready for execution; `README.md` and `ddms/` not yet assembled).
  - `tested` — Telemetry collected in `telemetry/` and analyzed in `worklog/telemetry-analysis.md`.
  - `assembled` — Canonical procedures finalized, DDMs rendered, `README.md` written and passing `tools/trr_lint.py`.
  - `staged` — Isolated `tired-labs/techniques` snapshot generated via `tools/stage_upstream.py` and verified.
- **Human review & upstream tracking**:
  - Unmerged feature branches represent TRRs **pending human review**; merging to `main` marks a TRR **confirmed / approved**. Inspect both via `python3 tools/trr_status.py`.
  - Each TRR entry in `research/index.json` may record an optional `upstream` object (`status`: `not_submitted` | `draft_pr` | `pr_open` | `merged`, `pr_url`, `assigned_id`) tracking publication in `tired-labs/techniques`.
  - `atomics/` remains hosted in this repo as an ART-compatible directory (no upstream push to `redcanaryco/atomic-red-team`).
- **Style guide & formatting enforcement**: Follow [`docs/TRR-STYLE-GUIDE.md`](docs/TRR-STYLE-GUIDE.md) for single-source-of-truth linking, DDM minimalism, cross-TRR references, and Telemetry Coverage Summary tables. Do not guess at TIRED Labs style rules—run `tools/trr_lint.py` and `tools/art_lint.py`.
- **Contributor attribution**: Never leave placeholder contributor names (`Research Contributor`, `Contributor Name`) in assembled TRRs or Sigma rules. Read the operator's configured identity via `python3 tools/setup_contributor.py --show` (stored in gitignored `env/contributor.json`); if unset, prompt the operator to run `python3 tools/setup_contributor.py`.

## Commands

```bash
# Configure or inspect local contributor attribution (saved to gitignored env/contributor.json)
python3 tools/setup_contributor.py
python3 tools/setup_contributor.py --show

# View confirmed TRRs on main (with upstream status), pending branches, and backlog items
python3 tools/trr_status.py --fetch

# Regenerate research/README.md whenever a TRR changes stage, merges, or updates upstream status
python3 tools/trr_status.py --fetch --write-md

# Check whether research/README.md is out of date
python3 tools/trr_status.py --check-md

# Generate a fresh 6-hex short-GUID local TRR ID
python3 tools/trr_lint.py --new-id

# Lint assembled TRRs (skips Stage 1 "hypothesized" entries unless --all is passed)
python3 tools/trr_lint.py

# Lint all Atomic Red Team YAMLs
python3 tools/art_lint.py

# Render Arrows.app DDM JSON to PNG (and stamp source SHA-256)
python3 tools/render_ddm.py research/trr<6hex>/<platform>/ddms/*.json
python3 tools/render_ddm.py --check research/trr<6hex>/<platform>/ddms/*.json

# Stage an isolated tired-labs/techniques snapshot directly from main into upstream/<trr_id>/
python3 tools/stage_upstream.py TRR013EE1
```

## Boundaries

- **External test execution is out of scope** for this workflow unless explicitly run by the operator outside the repo.
- **Upstream PR filing is a human step.** Prepare and validate bundles under `upstream/` per [`UPSTREAM.md`](UPSTREAM.md); do not push to or open PRs against external repositories.
- **Raw telemetry stays local.** Never commit files inside `research/trr*/*/telemetry/` (gitignored). Record sanitized findings and field schemas in `worklog/telemetry-analysis.md`.
