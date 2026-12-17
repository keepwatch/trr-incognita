# research-test-detect

A staging repository and lightweight, AI-assisted workflow for **test-first empirical threat research**.

This repository integrates [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) validation test authoring directly into the initial [TIRED Labs](https://github.com/tired-labs/techniques) Technique Research Report (TRR) workflow. Instead of finalizing procedures and Detection Data Models (DDMs) from theory alone, candidate procedures are tested first against a real target environment and consolidated from observed telemetry before assembling the TRR and staging upstream pull requests.

## Workflow Overview

```mermaid
flowchart LR
    subgraph S1["Stage 1: Hypothesize & Build Tests"]
        A["Technique x Product"] --> B["Prior Art & Product Docs"]
        B --> C["MECE Candidate Procedures\n(P1..Pn)"]
        C --> D["Expected Telemetry Theory"]
        D --> E["Atomic Red Team Tests\n(atomics/)"]
    end

    E --> X["External Lab Execution\n(Drop raw logs in telemetry/)"]

    subgraph S2["Stage 2: Analyze, Consolidate & Assemble"]
        X --> F["Telemetry Analysis"]
        F --> G["Merge Overlapping Paths\n(TRRNNNN.PLAT.A/B/C)"]
        G --> H["Build & Render DDMs"]
        H --> I["Assemble TRR & Lint"]
        I --> J["Stage Upstream PRs\n(tired-labs + ART)"]
    end
```

## Repository Layout

| Path | Purpose |
| --- | --- |
| [`AGENTS.md`](AGENTS.md) | Tool-agnostic agent guide, analytical invariants, and commands |
| [`.agents/skills/`](.agents/skills/) | Portable Stage 1 (`trr-hypothesize`) and Stage 2 (`trr-assemble`) skills |
| [`research/`](research/README.md) | TRR staging folders (`trr<6hex>/<platform>/`), worklogs, templates, and `index.json` |
| [`atomics/`](atomics/) | Atomic Red Team-formatted validation tests by ATT&CK technique ID |
| [`controls/`](controls/README.md) | Preventive hardening guides, telemetry ingestion docs, Sigma field mappings, and experimental Sigma rules |
| [`docs/platforms/`](docs/platforms/) | Product-specific architecture and telemetry references (starting with ServiceNow) |
| [`tools/`](tools/) | Deterministic offline linters (`trr_lint.py`, `art_lint.py`), contributor setup (`setup_contributor.py`), DDM renderer, and upstream exporter |
| [`UPSTREAM.md`](UPSTREAM.md) | Filing rules and checklists for `tired-labs/techniques` and `redcanaryco/atomic-red-team` |

## Quickstart

```bash
pip install -r requirements.txt

# One-time setup: configure your local contributor attribution (saved to gitignored env/contributor.json)
python3 tools/setup_contributor.py

# Generate a fresh collision-free 6-hex local TRR ID
python3 tools/trr_lint.py --new-id

# Lint assembled TRRs (structure, TIRED Labs style guide, DDM hash freshness, index.json)
python3 tools/trr_lint.py

# Lint Atomic Red Team YAML files (schema, supported_platforms, input args, hygiene)
python3 tools/art_lint.py

# Render Arrows.app JSON DDMs to PNG (stamps sha256 into PNG metadata)
python3 tools/render_ddm.py research/trr013ee1/snow/ddms/*.json

# Stage clean upstream bundles in upstream/ for PR filing (remaps TRR<6HEX> -> TRR0000)
python3 tools/stage_upstream.py TRR013EE1
```

## Security & Telemetry Hygiene

Raw telemetry dumps captured from lab or Personal Developer Instances (PDIs) belong under `research/trr<6hex>/<platform>/telemetry/`, which is gitignored by default. Never commit real tenant URLs, credentials, session cookies, or unredacted customer data; commit only sanitized observations and field excerpts in `worklog/telemetry-analysis.md`.
