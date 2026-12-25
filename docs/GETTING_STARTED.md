# Getting Started with TRR Incognita

Welcome! This guide walks through setting up the repository, finding an open Technique Research Report (TRR) to work on, and taking it from idea to a confirmed report on `main`.

## 1. What This Repo Does

TRR Incognita uses a **test-first** workflow for writing [TIRED Labs](https://github.com/tired-labs/techniques) Technique Research Reports (TRRs):

1. **Stage 1 (`hypothesized`)** — Research a technique × product pair, propose MECE candidate procedures (`P1..Pn`), theorize expected telemetry, and author paired Atomic Red Team (ART) validation tests under `atomics/`.
2. **Lab execution** — Run those ART tests in an authorized test environment and save captured logs locally under `research/trr<6hex>/<platform>/telemetry/<candidate>/` (gitignored).
3. **Stage 2 (`tested` → `assembled`)** — Reconcile observed telemetry, merge overlapping paths into canonical procedures (`A`, `B`, ...), render Detection Data Models (DDMs), write the TRR, and pass all linters.
4. **Review & upstream (`main` → `staged`)** — Feature branches hold work pending human review. Merging into `main` marks a TRR confirmed. From `main`, you can optionally cut an isolated PR bundle for `tired-labs/techniques`.

## 2. One-Time Local Setup

```bash
# 1. Install Python dependencies
pip install -r requirements.txt

# 2. Configure your contributor attribution (stored in gitignored env/contributor.json)
python3 tools/setup_contributor.py

# 3. Fetch all draft branches and inspect current TRR status + backlog
python3 tools/trr_status.py --fetch
```

If you are researching a product with a platform reference doc (for example, [`docs/platforms/servicenow.md`](platforms/servicenow.md)), read it first for architecture notes, known telemetry caveats, and lab bootstrap instructions.

## 3. Pick a TRR from the Backlog

Open the central tracker in **[`research/README.md`](../research/README.md)**:

- Each product has its own table (for example, **ServiceNow (`snow`)** and **Confluence (`confluence`)**).
- Look for rows with Stage **`unstarted`** and Review Status **`backlog`** — these have no branch yet and are ready to claim.
- The backing file for backlog items and priorities is **[`research/backlog.json`](../research/backlog.json)**.
  - Priority values are `High`, `Medium`, `Low`, or `TBD`.
  - If you have a new technique × product idea that isn't listed yet, add an entry to `research/backlog.json` and run `python3 tools/trr_status.py --fetch --write-md`.

## 4. Write Your First TRR

### Create a branch and generate an ID

Use a short `<platform>-<attack-id>` branch name (e.g., `snow-t1053`) so reviewers can spot it easily:

```bash
git checkout -b snow-t1053
python3 tools/trr_lint.py --new-id
```

The generated ID (e.g., `TRR1A2B3C`) is a collision-free local ID. When staging for `tired-labs/techniques`, `tools/stage_upstream.py` automatically remaps it to `TRR0000`.

### Stage 1: Hypothesize & build ART tests

Follow [`.agents/skills/trr-hypothesize/SKILL.md`](../.agents/skills/trr-hypothesize/SKILL.md) (or ask an AI agent in this repo to run Stage 1 using that skill):

- Record sourced research and `[?]` open questions in `research/trr<6hex>/<platform>/worklog/background.md` and `worklog/hypotheses.md`.
- Build safe, parameterized, cleanable ART tests in `atomics/<ATT&CK-ID>/<ATT&CK-ID>.yaml`.
- Register the TRR in `research/index.json` with `"status": "hypothesized"`.
- Validate ART YAML and refresh the tracker:

  ```bash
  python3 tools/art_lint.py
  python3 tools/trr_status.py --fetch --write-md
  ```

### Run tests in your lab

Execute the ART tests against your authorized test environment (never a production tenant) and export captured logs into:

```text
research/trr<6hex>/<platform>/telemetry/<candidate>/
```

`telemetry/` is gitignored — never commit raw logs, real tenant hostnames, cookies, or tokens.

### Stage 2: Analyze telemetry & assemble the TRR

Follow [`.agents/skills/trr-assemble/SKILL.md`](../.agents/skills/trr-assemble/SKILL.md):

- Document sanitized findings and candidate merges in `worklog/telemetry-analysis.md`.
- Author Arrows.app DDM JSON files under `ddms/` and render PNGs:

  ```bash
  python3 tools/render_ddm.py research/trr<6hex>/<platform>/ddms/*.json
  ```

- Write `research/trr<6hex>/<platform>/README.md` following [`docs/TRR-STYLE-GUIDE.md`](TRR-STYLE-GUIDE.md) and using your configured contributor name (`python3 tools/setup_contributor.py --show`).
- Update `research/index.json` to `"status": "assembled"` with canonical `procedures` and `candidate_map`.
- Lint and regenerate the tracker:

  ```bash
  python3 tools/trr_lint.py
  python3 tools/art_lint.py
  python3 tools/trr_status.py --fetch --write-md
  ```

## 5. Review, Merge & Upstream Staging

1. Push your feature branch and open it for review — while unmerged, it appears in [`research/README.md`](../research/README.md) as `branch <name>`.
2. Once merged to `main`, it becomes a confirmed TRR in the repository. Re-run `python3 tools/trr_status.py --fetch --write-md` whenever a TRR moves stage or merges.
3. To prepare an isolated PR bundle for `tired-labs/techniques`, follow [`UPSTREAM.md`](../UPSTREAM.md) and run:

   ```bash
   python3 tools/stage_upstream.py TRR<6HEX>
   ```

   Update the TRR's `upstream` block (`status`, `pr_url`, `assigned_id`) in `research/index.json` on `main` after opening or merging the PR, then regenerate [`research/README.md`](../research/README.md).

## 6. Adding a New Product / DPM

1. Add the platform code and display name to [`platforms.json`](../platforms.json) (set `"upstream_registered": false` if not yet registered in `tired-labs/techniques`).
2. Add unstarted items to [`research/backlog.json`](../research/backlog.json) using that platform code (optionally add it to `always_show_platforms` to render a section before items exist).
3. Run `python3 tools/trr_status.py --fetch --write-md`.

## Further Reading

- [`AGENTS.md`](../AGENTS.md) — Core analytical invariants, conventions, and commands
- [`research/README.md`](../research/README.md) — Live per-product TRR tracker and backlog
- [`docs/TRR-STYLE-GUIDE.md`](TRR-STYLE-GUIDE.md) — Formatting, DDM minimalism, and linking rules
- [`UPSTREAM.md`](../UPSTREAM.md) — Staging and submitting PRs to `tired-labs/techniques`
