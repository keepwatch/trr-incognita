---
name: platform-threat-model
description: >-
  Stage 0 of the research-test-detect workflow: onboard a new product/platform by
  mapping its attack surface as an interactive HTML MITRE ATT&CK attack-path graph,
  identifying left-of-boom and terminal chokepoints, registering the platform in
  platforms.json, creating docs/platforms/<platform>.md, and populating a
  prioritized 1-to-1 TRR backlog in research/backlog.json before starting Stage 1.
---

# Stage 0: Platform Threat Modeling & TRR Prioritization

Analyze a new target product/platform from first principles to map how real attacks unfold, separate unavoidable chokepoints from bypassable hops, and produce a prioritized TRR backlog **before** kicking off Stage 1 (`trr-hypothesize`).

## Deliverables

1. **Platform registration** in `platforms.json` (e.g., `"confluence"` with `art_platforms: ["saas"]` and `upstream_registered: false`).
2. **Interactive HTML Attack-Path Graph** at `docs/platforms/<platform>-attack-graph.html` — self-contained, offline-ready HTML (zero external CDN dependencies, automatic light/dark `prefers-color-scheme` support). Do **not** duplicate the graph as a static Mermaid diagram in Markdown.
3. **Platform Reference** at `docs/platforms/<platform>.md` — durable architecture, execution surfaces, deployment deltas, native telemetry sources & tier gates (unverified claims tagged `[?]`), prioritized TRR backlog, and Atomic Red Team authoring conventions.
4. **Populated TRR Backlog** in `research/backlog.json` — 1-to-1 prioritized entries (`High` / `Medium` / `Low`), then regenerate `research/README.md` via `python3 tools/trr_status.py --fetch --write-md`.

---

## Process & Modeling Principles

### 1. Align on Scope First
Before charting paths, establish:
- **Deployment model(s)**: Cloud/SaaS, self-hosted/Data Center, or unified graph with deployment badges (`Cloud` / `DC` / `Both`). Avoid hardcoding temporary lab-availability notes into durable platform documentation.
- **System boundary**: What is strictly inside the platform vs. out of scope (e.g., external IdP compromise).
- **Starting postures (Post-Initial Access)**: Valid user sessions/cookies/tokens, elevated admins, third-party apps/OAuth integrations, service accounts/CI tokens.
- **Attacker end-goals**: Map directly to terminal ATT&CK tactics (`Exfiltration`, `Lateral Movement`, `Impact`).
- **Licensing / telemetry baseline**: Assume full/enterprise feature visibility for mapping, and explicitly document which features and audit logs are tier-gated.

### 2. Structure the Attack Graph with MITRE ATT&CK Tactics
Build the primary left-to-right flow using **only the MITRE ATT&CK tactics that operate directly on-platform**:

- **Entry Anchor**: `Post-Initial Access` (starting postures).
- **On-Path Tactic Columns**:
  1. `Discovery (TA0007)` *(optional / bypassable)*
  2. `Privilege Escalation (TA0004)` *(optional / lower-priv paths only)*
  3. `Execution (TA0002)` *(optional / on-platform logic only)*
  4. `Collection (TA0009)` *(optional / on-platform staging only)*
  5. `Credential Access (TA0006)` *(harvesting credentials/secrets for pivot or exfil)*
  6. **Terminal Tactics** (stacked in clearly labeled zones): `Exfiltration (TA0010)`, `Lateral Movement (TA0008)`, `Impact (TA0040)`.
- **Explicitly exclude from path columns**: `Reconnaissance`, `Resource Development`, `Initial Access` (assumed completed at entry), and `Command & Control` (operates off-platform for SaaS).
- **Off-Path Cross-Cutting Enablers tray**: Place `Persistence (TA0003)` and `Defense Evasion / Impairment (TA0005)` in a dedicated panel below the main flow rather than forcing them into inline columns. Include boundary-weakening precursors (e.g., enabling Public Links or Anonymous Access) and defender-lockout precursors under `Defense Evasion / Impairment`. Clicking an enabler card should highlight the on-path nodes it supports.

### 3. Enforce SaaS-Accurate Tactic Boundaries
- **Optional / bypassable columns**: Render conditional columns (`Discovery`, `Privilege Escalation`, `Execution`, `Collection`) with dashed headers and explicit bypass edges:
  - **Discovery** is skipped when the attacker already knows a target URL, record ID, or space key.
  - **Privilege Escalation** applies only to lower-privileged paths—existing admins bypass it directly.
  - **Execution** is reserved strictly for on-platform server/workflow/app/agent/plugin logic. Direct UI click-ops, stolen cookies, browser automation, and client-side REST API scripts bypass `Execution`.
  - **Collection vs. Exfiltration in SaaS**: Reserve `Collection (TA0009)` strictly for **on-platform staging/archiving** (e.g., building a Space/Site export archive or staging a host DB dump). When an attacker-controlled client reads data via REST API/UI, pulls via Public Link, or receives an outbound webhook/URL-fetch push, data leaves the platform immediately—those paths **skip Collection straight into `Exfiltration (TA0010)`**.

### 4. Build the Interactive HTML Attack Graph
Save a standalone, offline-ready HTML file at `docs/platforms/<platform>-attack-graph.html`:
- **Zero external CDNs** (inline CSS with `:root` + `@media (prefers-color-scheme: dark)` variables, inline vanilla JS, crisp SVG).
- **Interactive controls**: Deployment filter (if applicable), Terminal Tactic filter (`Exfiltration` / `Lateral Movement` / `Impact`), Reset button, and a toggleable **Prioritization Lens**.
- **Click-to-trace**: Clicking any node dims unrelated nodes/edges, highlights all upstream and downstream paths through it, and opens a detail inspector showing mechanisms, tier gates, telemetry, deployment deltas, backlog slot, and clickable upstream/downstream/enabler links.

### 5. Prioritize Chokepoints & Size the TRR Backlog (1-to-1)
Apply the **Prioritization Lens**:
- **Left-of-Boom Chokepoints** (highest leverage): Unavoidable pre-objective convergence hops immediately before Exfiltration, Lateral Movement, or Impact (e.g., on-platform export staging, workflow/automation execution, app/plugin execution, and high-signal off-path precursors like boundary weakening or admin lockout).
- **Terminal Chokepoints**: Direct endpoints where no mandatory prior hop exists (e.g., direct API/UI data pull skipping Collection) or cheap, high-signal terminal detections (e.g., irreversible trash purge / data destruction).
- **Bypassable Early-Warning Hops**: `Discovery` and `Privilege Escalation` remain in the graph for completeness and defense-in-depth, but are **not** primary chokepoints.

Apply strict **TRR sizing and ATT&CK hygiene**:
- **1-to-1 per graph node & single tactic**: Never combine techniques from different ATT&CK columns (e.g., do not bundle Collection `T1213.001` with direct SaaS Exfiltration in one TRR).
- **Respect ATT&CK's host bias**: When a SaaS-native technique does not cleanly fit an existing MITRE ATT&CK technique, mark it **`Candidate New ATT&CK Technique`** for clean standalone authoring and future upstream ATT&CK submission rather than forcing an inaccurate mapping.
- **Temporary ID lifecycle**: Use short temporary node IDs (`EF1`, `C1`, `EX1`, `DE5`, etc.) during Stage 0. Replace each temporary ID with its canonical `TRR<6HEX>` ID in both `docs/platforms/<platform>.md` and `docs/platforms/<platform>-attack-graph.html` once Stage 1 starts for that item.

### 6. Author `docs/platforms/<platform>.md` & Populate `research/backlog.json`
- Point readers to `docs/platforms/<platform>-attack-graph.html` at the top of `docs/platforms/<platform>.md` as the best place to start.
- Document execution surfaces, deployment deltas, native telemetry sources & blind spots (tagging unverified claims `[?]`), the 1-to-1 prioritized TRR backlog, and ART authoring conventions (including **Playwright or equivalent browser automation with injected/stolen session cookies** for UI-driven procedures alongside `curl`/Python REST API tests).
- Add the prioritized 1-to-1 items (`High` / `Medium` / `Low`) to `research/backlog.json` and regenerate `research/README.md` with `python3 tools/trr_status.py --fetch --write-md`.
- Run `python3 tools/trr_lint.py` to confirm repository hygiene, then stop cleanly before Stage 1 (`trr-hypothesize`).
