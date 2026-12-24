# Contributing Upstream

This repository is an intermediate staging workspace. Each completed research effort produces two primary upstream artifacts (plus an optional future third artifact for detections):

| Artifact | Local Staging Path | Upstream Repository | Upstream Target Path |
| --- | --- | --- | --- |
| Technique Research Report (TRR) + DDMs | `research/trr<6hex>/<platform>/` | [tired-labs/techniques](https://github.com/tired-labs/techniques) | `reports/trr0000/<platform>/` |
| Atomic Red Team validation tests | `atomics/<ATT&CK-ID>/` | [redcanaryco/atomic-red-team](https://github.com/redcanaryco/atomic-red-team) | `atomics/<ATT&CK-ID>/` |
| Sigma detection rules *(optional)* | `controls/sigma/` | [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) | `rules/...` by log source |

> Opening pull requests against upstream projects is always a human step. Use `python3 tools/stage_upstream.py <TRR_ID>` to generate clean, conformance-checked bundles in `upstream/`, then fork and submit under your own GitHub account.

---

## Automated Staging

```bash
python3 tools/stage_upstream.py TRR013EE1
```

This creates:
- `upstream/tired-labs/reports/trr0000/<platform>/`
- `upstream/atomic-red-team/atomics/<ATT&CK-ID>/`

---

## 1. TRR → `tired-labs/techniques`

### What `stage_upstream.py` handles automatically
1. Remaps local `TRR<6HEX>` / `trr<6hex>` short-GUID IDs to the mandatory `TRR0000` / `trr0000` placeholder across `README.md`, procedure IDs (`TRR0000.<PLAT>.<LETTER>`), DDM filenames, and DDM embeds.
2. Rewrites local repository-relative reference links outside `ddms/` and `images/` (such as `controls/`, `docs/`, and `atomics/`) to `https://github.com/keepwatch/trr-incognita/blob/main/...` (or `tree/` for directories; overridable with `--repo-url` and `--repo-branch`) so links remain valid in `tired-labs/techniques`.
3. Excludes local-only staging artifacts (`worklog/`, `telemetry/`, and `research/index.json`).
4. Re-renders DDM PNGs from the remapped JSON files (if headless Chrome/Edge is available) so stamped hashes match.
5. Re-runs `tools/trr_lint.py` against the staged `trr0000` folder to verify TIRED Labs structure and `TRR-STYLE-GUIDE.md` rules (80-character wrapping, reference-style links, `-` bullets, sequential numbered lists, lowercase underscore asset names).

### Human checklist before opening the PR
- Verify `Contributors` in the Metadata table lists your real name/handle.
- If the platform code has `"upstream_registered": false` in [`platforms.json`](platforms.json) (for example, `snow` for ServiceNow), include the matching entry in `tired-labs/techniques/platforms.json` or confirm the preferred platform code with TIRED Labs maintainers.
- Run upstream's own linter in your fork before pushing:
  ```bash
  go run tools/trrlint/main.go reports/trr0000/<platform>/README.md
  python3 tools/index/index.py merge_test -f reports/trr0000/<platform>/README.md
  ```
- Submit one technique per PR; do not edit upstream's `index.json` (their merge bot assigns the final TRR number and updates the index).

---

## 2. Emulation Tests → `redcanaryco/atomic-red-team`

### What `stage_upstream.py` handles automatically
1. Copies `atomics/<ATT&CK-ID>/<ATT&CK-ID>.yaml` and `src/` to `upstream/atomic-red-team/atomics/<ATT&CK-ID>/`.
2. Strips local staging prefixes (`TRR<6HEX>.PLAT.X — ` / `P1 — `) from test names and removes internal staging comments (`# Staging reference:`).
3. Removes hand-assigned `auto_generated_guid` entries on newly authored tests (ART's CI assigns official GUIDs on merge).
4. Re-runs `tools/art_lint.py` on the staged YAML.

### Human checklist before opening the PR
- **Merge, do not overwrite.** Check whether `atomics/<ATT&CK-ID>/<ATT&CK-ID>.yaml` already exists in `redcanaryco/atomic-red-team`. If it does (e.g., `T1213.yaml`), append your new entries to the existing `atomic_tests:` list and preserve upstream's `display_name` and existing GUIDs.
- Verify `supported_platforms` uses valid ART values (e.g., `saas` for ServiceNow) and that all tests include clear `input_arguments` defaults, `prereq_command` checks where applicable, and safe `cleanup_command` blocks.
- Run ART's validator in your fork:
  ```bash
  cd atomic-red-team
  poetry install
  poetry run python runner.py validate
  ```
- Submit one technique per PR.
