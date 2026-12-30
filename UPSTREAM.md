# Contributing Upstream

This repository serves as your confirmed library of Technique Research Reports (TRRs) and Atomic Red Team-compatible emulation tests:

- **Feature branches** hold research and assembled TRRs **pending human review**.
- **`main`** holds **human-approved, confirmed TRRs** and ART-compatible tests (`atomics/`), usable immediately even if upstream review takes time.
- **Upstream submissions** target [`tired-labs/techniques`](https://github.com/tired-labs/techniques) by cutting an isolated per-TRR snapshot directly from `main`.
- **Emulation tests (`atomics/`)** remain hosted in this repository as an ART-compatible directory for Atomic Red Team execution tooling (no upstream push to `redcanaryco/atomic-red-team` is required). Staged TRRs automatically rewrite relative `atomics/` links to point to this repository's `main` branch.

| Artifact | Local Path | Upstream Repository | Upstream Target Path |
| --- | --- | --- | --- |
| Technique Research Report (TRR) + DDMs | `research/trr<6hex>/<platform>/` | [tired-labs/techniques](https://github.com/tired-labs/techniques) | `reports/trr0000/<platform>/` |
| Atomic Red Team validation tests | `atomics/<ATT&CK-ID>/` | *(kept local in this repo — ART-compatible)* | N/A |
| Sigma detection rules *(optional)* | `controls/sigma/` | [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) | `rules/...` by log source |

> Opening pull requests against upstream projects is always a human step. Use `python3 tools/stage_upstream.py <TRR_ID>` to cut a clean, isolated snapshot from `main` into `upstream/<trr_id>/`, then push to your fork and submit under your own GitHub account.

---

## Check Confirmed vs. Pending TRRs

```bash
python3 tools/trr_status.py --fetch
```

This shows:
- **Confirmed / Approved TRRs (`main`)** with their `tired-labs/techniques` upstream status (`not_submitted`, `draft_pr`, `pr_open`, `merged`, assigned ID, and PR URL from `research/index.json`).
- **Pending Human Review** — every unmerged branch touching `research/`.

---

## Automated Snapshot Staging (TRR → `tired-labs/techniques`)

```bash
# Cut an isolated snapshot of TRR013EE1 directly from `main` (default)
python3 tools/stage_upstream.py TRR013EE1

# Or snapshot from a specific ref (e.g., origin/main) or preview local uncommitted edits
python3 tools/stage_upstream.py TRR013EE1 --ref origin/main
python3 tools/stage_upstream.py TRR013EE1 --working-tree
```

This creates an isolated, per-TRR bundle that won't collide with other staged TRRs:
- `upstream/<trr_id>/tired-labs/reports/trr0000/<platform>/`
- `upstream/<trr_id>/snapshot.json` (records `source_ref`, exact `source_commit` SHA, and timestamp)

### What `stage_upstream.py` handles automatically
1. Extracts **only** `research/index.json`, `platforms.json`, and `research/<trr_id>/<platform>/` from `--ref main` via `git archive` (ignoring uncommitted edits, unmerged branches, and other TRRs).
2. Remaps local `TRR<6HEX>` / `trr<6hex>` short-GUID IDs to the mandatory `TRR0000` / `trr0000` placeholder across `README.md`, procedure IDs (`TRR0000.<PLAT>.<LETTER>`), DDM filenames, and DDM embeds.
3. Excludes local-only staging artifacts (`worklog/`, `telemetry/`, and `research/index.json`).
4. Rewrites local repository-relative reference links outside `ddms/` and `images/` (such as `controls/`, `docs/`, and `atomics/`) to `https://github.com/keepwatch/trr-incognita/blob/main/...` (or `tree/` for directories; overridable with `--repo-url` and `--repo-branch` / `--emulation-ref`) so links remain valid in `tired-labs/techniques`.
5. Re-renders DDM PNGs from the remapped JSON files (if headless Chrome/Edge is available) so stamped hashes match.
6. Re-runs `tools/trr_lint.py` against the staged `trr0000` folder to verify TIRED Labs structure and `TRR-STYLE-GUIDE.md` rules (80-character wrapping, reference-style links, `-` bullets, sequential numbered lists, lowercase underscore asset names).

### Human checklist before opening the PR
- Verify `Contributors` in the Metadata table lists your real name/handle (run `python3 tools/setup_contributor.py` once to save your local contributor profile in `env/contributor.json`).
- If the platform code has `"upstream_registered": false` in [`platforms.json`](platforms.json) (for example, `snow` for ServiceNow), include the matching entry in `tired-labs/techniques/platforms.json` or confirm the preferred platform code with TIRED Labs maintainers.
- Run upstream's own linter in your fork before pushing:
  ```bash
  go run tools/trrlint/main.go reports/trr0000/<platform>/README.md
  python3 tools/index/index.py merge_test -f reports/trr0000/<platform>/README.md
  ```
- Submit one technique per PR; do not edit upstream's `index.json` (their merge bot assigns the final TRR number and updates the index).
- After opening or merging the upstream PR, update the TRR's `upstream` block (`status`, `pr_url`, `assigned_id`) in `research/index.json` on `main`.
