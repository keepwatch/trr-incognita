# Platform Reference: Confluence (`confluence`)

A living architectural, threat-model, and telemetry reference for researching Trusted Service Infrastructure (TSI) techniques on **Atlassian Confluence** (covering **Confluence Cloud** and **Confluence Data Center**). Claims not yet empirically verified in a lab environment are tagged `[?]` and will be updated as Stage 2 TRRs complete.

> **Start Here — Interactive Attack-Path Explorer**: [`confluence-attack-graph.html`](confluence-attack-graph.html) ([hosted view](https://keepwatch.github.io/trr-incognita/platforms/confluence-attack-graph.html)) is the best place to start to understand how attacks unfold across Confluence; the assumptions captured there directly inform which TRRs are prioritized below. Open it in a browser to explore the unified Cloud + Data Center MITRE ATT&CK attack flow, filter by deployment model or terminal tactic (`Exfiltration`, `Lateral Movement`, `Impact`), and toggle the **Prioritization Lens**.
>
> **Temporary Node IDs**: Placeholder IDs in the graph and backlog below (e.g., `EF1`, `C1`, `EX1`, `DE5`) are temporary identifiers and should be replaced with canonical TRR IDs (`TRR<6HEX>`) in both this document and `confluence-attack-graph.html` as each TRR is researched.

## Platform Metadata

- **Local platform code**: `confluence` (`upstream_registered: false` in [`platforms.json`](../../platforms.json) until added to `tired-labs/techniques/platforms.json`)
- **Atomic Red Team `supported_platforms`**: `saas`
- **Licensing / Telemetry Baseline**: Confluence Cloud **Enterprise/Premium + Atlassian Guard** (tier-gated features and logging gaps on Free/Standard are noted explicitly)

---

## Core Architecture & Execution Surfaces

Confluence Cloud is a multi-tenant Atlassian SaaS knowledge platform organized around **Spaces** containing hierarchical **Pages**, **Blog Posts**, **Attachments**, **Comments**, **Page Version History**, **Space Trash / Archives**, **Confluence Databases**, **Whiteboards**, and **Smart Links**. Access is governed by Global Permissions, Space Permissions, Page Restrictions, and token/app scopes.

| Surface | Key Features / Mechanisms | Typical Security Boundary | Deploy |
| --- | --- | --- | --- |
| **Content & Search REST APIs** | REST API v2 (`/wiki/api/v2/*`), REST API v1 (`/wiki/rest/api/*`), CQL search (`/wiki/rest/api/search`), attachment downloads (`/wiki/download/attachments/*`), version history, Databases & Whiteboards APIs | Space Permissions, Page Restrictions, Classic vs. Scoped API Token scopes, Service Account scopes, OAuth 2.0 (3LO) scopes | `Both` (Databases/Whiteboards `Cloud`-only) |
| **Native Export & Backup** | Page Export (PDF/Word), Space Export (HTML/XML/PDF/CSV bundling attachments), Cloud Backup Manager / Site Export (full tenant ZIP) | Space Export permission (Space Admin/delegated), Site Export requires Confluence Admin (Cloud Backup Manager throttled per 24–48h `[?]`) | `Both` |
| **External Sharing** | Per-page **Public Links** (unauthenticated share URLs), **Anonymous Space Access** | Site-level toggle + Space/Page permission (Public Links often usable by standard users once enabled `[?]`); Anonymous Access requires Confluence Admin + Space Admin | Public Links `Cloud`; Anonymous `Both` |
| **Automation & AI** | **Confluence Automation** (event/scheduled triggers, `Send Web Request`, bulk archive/delete, permission ops), **Rovo / Atlassian Intelligence** (cross-space & Teamwork Graph search, Rovo Agents, URL-fetch) | Space Admin (space rules) / Confluence Admin (global rules); Rovo inherits calling user's permissions across Confluence and connected SaaS apps | `Cloud` (DC 9.2+ optional Teamwork Graph connector) |
| **Apps, OAuth & Integrations** | **Forge** & **Connect** Marketplace/custom apps, **OAuth 2.0 (3LO)** user-consented apps (`offline_access`), **Application Links** (Jira/Bitbucket), Webhooks | Confluence Admin for site app installs; standard users can often consent to 3LO OAuth apps unless blocked by Guard `[?]` | Forge/Connect `Cloud`; App Links/Webhooks `Both` |
| **Tokens & Service Accounts** | **Classic (unscoped)** API Tokens, **Scoped** API Tokens, **Service Accounts** (mandatory scoped tokens via `api.atlassian.com/ex/confluence/{cloudId}`), **Personal Access Tokens (PATs)** `[DC]` | User self-service for personal tokens (unless restricted by Guard auth policy); Org Admin for Service Accounts | Tokens/SAs `Cloud`; PATs `DC` |
| **Server Runtime & Host** | **Universal Plugin Manager (UPM)** `.jar`/`.obr` upload, **User Macros** (Velocity), ScriptRunner/Groovy, `confluence.cfg.xml`, local `home/attachments/`, underlying SQL DB (`CONTENT`, `BODYCONTENT`, `CWD_USER`) | Confluence System Admin → instant host OS RCE via UPM `.jar`; bypasses all application-layer Confluence controls and audit logs | `DC` only |

---

## Cloud vs. Data Center Architectural Deltas

Roughly ~70% of the attack graph overlaps across Cloud and Data Center (CQL search, REST API scraping, native exports, space/page permissions, secret mining, trash/version sabotage). Key divergences:

| Dimension | Confluence Cloud | Confluence Data Center |
| --- | --- | --- |
| **Execution Ceiling** | Sandboxed to SaaS controls: Automation (`EX1`), Forge/Connect/OAuth (`EX2`), Rovo (`EX3`). | System Admin = **instant host RCE** via UPM `.jar` or User Macros (`EX4` → `C2`/`CA3` → `EF2`/`LM3`/`IM2`). |
| **Content Containers** | Pages, Blogs, Attachments, Comments, History, Trash, **Databases**, **Whiteboards**, **Smart Links**. | Pages, Blogs, Attachments, Comments, History, Trash. |
| **External Sharing** | Per-page **Public Links** + Anonymous Spaces (`DE5`). | Anonymous Spaces only (`DE5`). |
| **Telemetry & Blind Spots** | Standard Product Audit Log misses read-only API/CQL access. **API Token Activity**, **App Activity Logs**, and **Audit Webhooks** require **Guard Premium or Cloud Enterprise**. | **Tomcat HTTP access logs** capture every API/attachment GET if collected; host RCE bypasses all Confluence app telemetry. |

---

## Primary Native Telemetry Sources & Tier Gates

*(Empirical verification of exact event schemas, API vs. UI bypass behavior, and field fidelity will be recorded here as Stage 2 TRRs complete.)*

| Telemetry Source | Tier / Requirement | What It Records | Known Caveats & Blind Spots |
| --- | --- | --- | --- |
| **Confluence Product Audit Log** (`/wiki/admin/audit`, REST v1 `/rest/api/audit`) | Standard, Premium, Enterprise *(unavailable on Free)* | Admin/config mutations, Global & Space Permission changes, Group edits, App installs, Space/Page Exports, Public Link toggles, Space deletions, Trash purges `[?]` | **Write/admin-biased**: does **not** record read-only page views, CQL searches, or REST API content/attachment/history reads `[?]`. |
| **Atlassian Organization Audit Log & Webhooks** | Basic org events (180d without Guard / 365d with Guard); **API Token Activity, App Activity Logs, Audit Log Webhooks & Event Exclusions require Guard Premium or Cloud Enterprise** | Org-level identity/token creation, API token resource access (Guard Premium/Enterprise), third-party app activity, Space/Page exports, real-time SIEM webhook streaming | Without **Guard Premium or Cloud Enterprise**, API token reads (`EF1`, `D1`, `D2`, `CA1`) and app activity (`EX2`) are major blind spots. Org Admins can also add **Event Exclusions** or disable **Audit Webhooks** (`DE1`). |
| **Confluence Content Analytics / View History** | Cloud Premium & Enterprise | Interactive UI page views and user engagement | Historically tracks browser UI views; whether REST API reads, attachment downloads, or Rovo queries register here requires lab verification `[?]`. |
| **Confluence Automation Audit Log** | Cloud Premium & Enterprise *(per-rule execution log)* | Rule executions, triggers, and `Send Web Request` status | Stored separately from the main Product/Org Audit Log and frequently omitted from SIEM ingestion; outbound HTTP payload bodies are not logged in SIEMs `[?]`. |
| **Rovo / Guard AI Security Logs** | Cloud with Rovo + Guard | Rovo queries, connector access, and Rovo Security policy events `[?]` | Separate from classic Confluence Product Audit Log; indirect prompt injection URL-fetch egress has minimal native visibility `[?]`. |
| **DC Audit Log & Tomcat Access Logs** `[DC]` | Data Center (Audit levels: Off / Base / Advanced / Full) | DC Audit Log records admin/perm/export/UPM events; Tomcat access logs record all HTTP GET/POST URLs and status codes | DC Audit Log level can be downgraded by System Admin (`DE2`); host RCE (`EX4`) bypasses all application telemetry. |

---

## Prioritized TRR Backlog

Each backlog item maps **1-to-1 to a single technique node and single ATT&CK tactic** from [`confluence-attack-graph.html`](confluence-attack-graph.html) — never merging distinct tactics (such as Collection and Exfiltration) into a single TRR. Because MITRE ATT&CK is historically host-centric, SaaS-native techniques that do not fit an existing ATT&CK technique cleanly are marked **`Candidate New ATT&CK Technique`** so they can be authored cleanly and submitted upstream to ATT&CK.

Prioritization principles:
1. **Left-of-boom first, plus unavoidable/cheap terminal detections**: Prioritize convergence hops immediately before objectives, or terminal techniques where no mandatory prior hop exists.
2. **Exclude bypassable early-warning hops as primary chokepoints**: `Discovery (TA0007)` and `Privilege Escalation (TA0004)` remain in the graph for completeness, but can be skipped by attackers with known target URLs or admin access.
3. **Replace temporary IDs**: Replace each temporary graph ID (`EF1`, `C1`, etc.) with its assigned `TRR<6HEX>` ID once Stage 1 begins.

| Priority | Temp ID | Tactic | Candidate TRR Technique | MITRE ATT&CK Mapping | Chokepoint Type | Deploy | Rationale |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **P1** | `EF1` | Exfiltration (`TA0010`) | **Direct API / UI Data Pull** (REST v1/v2 pages, attachments, version history, Databases, browser scraping) | *Candidate New ATT&CK Technique* *(SaaS read-as-exfil; distinct from Collection `T1213.001`)* | **Terminal Chokepoint** *(no mandatory prior hop)* | Both | Highest-convergence exfil surface across all 4 starting postures; exposes the sharpest Cloud telemetry blind spot (silent on Standard/Free without Guard Premium API Token Activity). |
| **P2** | `C1` | Collection (`TA0009`) | **Native Export Staging** (Page PDF/Word, Space HTML/XML/PDF/CSV, Site Backup ZIP) | `T1213.001` *(Data from Information Repositories: Confluence)* | **Left-of-Boom Staging** | Both | High-signal on-platform staging chokepoint right before archive download (`EF2`); empirically verifies which export modes emit Product/Org Audit Log events. |
| **P3** | `EX1` | Execution (`TA0002`) | **Confluence Automation Rule Execution** (Event-triggered & scheduled on-platform workflows) | *Candidate New ATT&CK Technique* *(SaaS Workflow Execution; related to `T1059`)* | **Left-of-Boom Execution** | `Cloud` | Native server-side execution engine that can drive outbound webhook exfil (`EF4`) or bulk destruction (`IM1`) while logging to a separate, often-unmonitored Automation Audit Log. |
| **P4** | `DE5` | Defense Evasion (`TA0005`) | **Public Link & Anonymous Access Exposure** (Weakening auth boundaries for external access) | `T1562` / *Candidate New ATT&CK Technique* *(SaaS Access-Boundary Weakening)* | **Left-of-Boom Precursor** | Both | Cheap, high-signal pre-exfiltration enabler before `EF3`; Cloud Public Links can often be toggled by standard users for surgical single-page leakage. |
| **P5** | `IM1` | Impact (`TA0040`) | **Bulk Delete & Trash / Version Purge** (Page/space deletion, Space Trash Purge, version history erasure) | `T1485` *(Data Destruction)* | **Cheap Terminal Chokepoint** | Both | Covers irreversible Confluence Cloud destruction; separates recoverable soft-deletes from permanent Trash Purge and version deletion. |
| **P6** | `EF4` | Exfiltration (`TA0010`) | **Outbound Webhook & Rovo URL-Fetch Push** (Server-side data push skipping Collection) | `T1567` *(Exfiltration Over Web Service)* | **Terminal Chokepoint** | `Cloud` | Server-to-attacker egress via Automation `Send Web Request` or Rovo URL-fetch with major payload-visibility blind spots. |
| **P7** | `CA1` | Credential Access (`TA0006`) | **Secrets in Docs, Attachments & Version History** (Extracting external cloud/CI/DB keys from Confluence content) | `T1552.001` *(Unsecured Credentials: Credentials In Files)* | **Bridge to Lateral Movement** | Both | Primary bridge from Confluence into external cloud/CI/DB infrastructure; validates whether reading historical versions or `.env`/`.pem` attachments leaves any trace. |
| **P8** | `DE6` | Defense Evasion (`TA0005`) | **Admin & Space Permission Lockout** (Revoking defender/admin access before or during Impact) | `T1531` *(Account Access Removal)* | **Left-of-Boom Precursor** | Both | High-signal defense-impairment technique (also capable of standalone Impact) via Space Permissions, Page Restrictions, and Admin group changes. |
| **P9** | `P1` | Persistence (`TA0003`) | **API & Service Account Token Minting** (Classic vs. Scoped API tokens and Service Account credentials) | `T1098.001` *(Additional Cloud Credentials)* | **Off-Path Persistence** | `Cloud` | Validates Classic (unscoped) vs. Scoped token boundaries, Service Account token endpoints, and Guard Premium audit coverage. |
| **P10** | `EX2` | Execution (`TA0002`) | **Forge / Connect / OAuth App Execution** (Executing scoped operations via installed apps or OAuth 3LO) | *Candidate New ATT&CK Technique* *(SaaS App / OAuth Execution)* | **Left-of-Boom Execution** | Both | Distinct from app installation persistence (`P3`); tests App Activity Log visibility and scope boundaries. |
| **P11** | `EX3` | Execution (`TA0002`) | **Rovo Agent / Prompt Execution** (Autonomous AI agent workflows & indirect prompt injection) | *Candidate New ATT&CK Technique* *(AI Agent / Prompt Execution)* | **Left-of-Boom Execution** | `Cloud` | Emerging Cloud-only vector with minimal classic audit visibility; conditional on Rovo availability in the test tenant. |
| **DC-Only** | `EX4` | Execution (`TA0002`) | **Plugin / Macro RCE** (UPM `.jar`/`.obr` upload, Velocity User Macros, ScriptRunner Groovy) | `T1059` / `T1505` | **Left-of-Boom Host Takeover** | `DC` | Deferred unless a Data Center lab environment is provisioned; documented here for completeness. |

---

## Atomic Red Team Authoring Conventions for Confluence

1. **Platform tag**: Use `supported_platforms: [saas]`.
2. **Executors**:
   - Prefer `bash` (`curl` + `jq`/Python) for HTTP/REST API v2/v1 tests.
   - Use **Playwright (or equivalent browser automation)** with injected/stolen session cookies to automate browser-driven procedures (e.g., interactive click-ops, Public Link UI flows, Cloud Backup Manager, Rovo UI, and testing browser vs. REST API telemetry differences).
   - Reserve `manual` only when browser automation is genuinely impractical.
3. **Authentication & Parameters**:
   - Parameterize `site_url` (default `https://example.atlassian.net`), `email` (default `atomic.test@example.com`), `api_token` / `auth_header`, `session_cookie` (for Playwright browser tests), `space_key` (default `ATOMIC`), and `page_id` via `input_arguments` (or source from gitignored `env/confluence.env`).
   - Support testing both **Classic API Tokens** (`https://{site}.atlassian.net/wiki/...`) and **Scoped / Service Account Tokens** (`https://api.atlassian.com/ex/confluence/{cloudId}/wiki/...`) where relevant.
   - Never hardcode real `.atlassian.net` tenant names, `cloudId`s, emails, cookies, or tokens.
4. **Safety & Cleanup**:
   - Create a dedicated synthetic test space (e.g., `ATOMICTEST`) with harmless marker pages/attachments (`ATOMIC_TEST_MARKER`) rather than touching real spaces.
   - Any test that creates pages, attachments, Public Links, Automation rules, or permission changes must revert/delete them in `cleanup_command`.
   - For destructive tests (`T1485`), target only synthetic test pages created in the test's setup step.
5. **Telemetry Capture**:
   - Record exact UTC start/end timestamps per candidate run (`P1..Pn`) so the operator can cleanly export **Confluence Product Audit Log** (`/wiki/rest/api/audit`), **Atlassian Org Audit Log** (if Guard/Enterprise is enabled), **Content Analytics**, and **Automation Audit Log** slices into `telemetry/<candidate>/`.
