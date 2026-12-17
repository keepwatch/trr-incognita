# ServiceNow (`snow`) Wave 2 — Temporary Cloud Session Handoff Plan

> **TEMPORARY DOCUMENT**: This file is a portable handoff plan for executing ServiceNow Wave 2 TRRs on a cloud instance in a fresh agent session. Delete `docs/WAVE2_PLAN.md` once Wave 2 is complete.

---

## Quick-Start Prompt for the New Cloud Session

Copy and paste this into your new cloud session after cloning/pulling this repository:

```text
Read `AGENTS.md`, `docs/platforms/servicenow.md`, `docs/WAVE2_PLAN.md`, `.agents/skills/trr-hypothesize/SKILL.md`, and `.agents/skills/trr-assemble/SKILL.md`.
Verify `env/snow.env`, Python (`pyyaml`), and headless Chrome/Chromium/Edge for `tools/render_ddm.py`, then check `python3 tools/snow_bootstrap.py --status`.
Once ready, confirm which technique to start first (or begin with `T1526` on branch `snow-t1526` off `main`), working through Wave 2 one independent branch per TRR off `main`.
```

---

## Repository & Completed Wave 1 State

- **Remote**: `origin` (`keepwatch/trr-incognita`) using Git **SHA-256** object format (`git rev-parse --show-object-format` → `sha256`).
- **Completed Wave 1 Branches (all pushed to `origin`; do NOT duplicate or modify)**:
  - `main`: `TRR013EE1` (`T1213` — Data from Information Repositories) + shared platform documentation:
    - `docs/platforms/servicenow.md`
    - `controls/servicenow/DEFENSIVE_RECOMMENDATIONS.md`
    - `controls/servicenow/INGESTION.md`
    - `controls/servicenow/FIELD_MAPPING.md`
    - `controls/README.md` and `controls/sigma/T1213/`
  - `snow-t1552`: `TRR22BC53` (`T1552` — Unsecured Credentials; 6 procedures `A`–`F`, 6 DDMs, 6 Sigma rules)
  - `snow-t1018`: `TRR8FD520` (`T1018` — Remote System Discovery: MID Servers & CMDB; 6 procedures `A`–`F`, 6 DDMs, 3 Sigma rules)
  - `snow-t1098-003`: `TRR3A7ACE` (`T1098.003` — Additional Cloud Roles & Inheritance; 7 procedures `A`–`G`, 7 DDMs, 3 Sigma rules)
  - `snow-t1685`: `TRR8C35E7` (`T1685` / `T1685.002` — Clear Activity History & Audit Suppression; 6 procedures `A`–`F`, 6 DDMs, 5 Sigma rules)
- **Branching Rule**: Create **one independent branch off `main`** per Wave 2 TRR so each TRR, its DDMs, ART YAML, and Sigma rules can be reviewed and merged separately. Leave any untracked local-only directories untouched if present.

---

## Cloud Instance Setup Checklist

1. **Clone with SHA-256 Git support**:
   - Ensure the cloud environment's Git client supports SHA-256 repositories (`git version >= 2.38` recommended) before running `git clone https://github.com/keepwatch/trr-incognita.git`.
2. **Create gitignored `env/snow.env`**:
   ```ini
   SNOW_INSTANCE_URL=https://dev00000.service-now.com
   SNOW_USER=t1213_user
   SNOW_API_KEY=<low-priv-user-api-key>
   SNOW_ADMIN_API_KEY=<admin-api-key>
   # Optional — only needed for legacy *.do endpoints and v_logfiles downloads:
   SNOW_ADMIN_COOKIE=<full Cookie: request header from DevTools Network tab>
   ```
   - **Cookie Capture Note**: Do **NOT** copy `document.cookie` — it omits `HttpOnly` cookies (`glide_session_store`, `BIGipServerpool_*`) and causes ServiceNow to authenticate as `guest` (`/session_timeout.do`). Copy the full `Cookie:` **Request Header** from browser DevTools → Network tab on a freshly loaded authenticated request.
3. **Verify Runtime Dependencies**:
   - `python3 --version` and `python3 -c "import yaml"` (`pip install pyyaml` if missing).
   - Verify headless Chrome/Chromium/Edge is installed and usable by `python3 tools/render_ddm.py --check research/trr013ee1/snow/ddms/*.json`.
4. **Verify ServiceNow API Bootstrap**:
   - Run `python3 tools/snow_bootstrap.py --status` (or `python3 tools/snow_bootstrap.py --setup` if targeting a fresh PDI with only one admin API key + Table API policy configured).
5. **Ephemeral Test Runners & Raw Telemetry**:
   - Wave 1 ad-hoc Python test runners lived in local scratch space and are not committed. Create fresh lightweight Python runners (`urllib.request`) in `/tmp` or session scratch space.
   - Store raw captured logs strictly inside gitignored `research/trr<6hex>/snow/telemetry/<candidate>/`.

---

## Established ServiceNow Brazil Empirical Facts (Carry-Forward Knowledge)

Avoid re-discovering these baseline behaviors verified across Wave 1 on ServiceNow Brazil:

- **`syslog_transaction` HTTP 403 Masking**: `syslog_transaction.http_response_code` records `'200'` even on Table API `HTTP 403` ACL denials (`syslog`, `sysevent`, and `security_log_0.txt` emit `0` rows). `output_length = '0'` is the only DB-table failure signal (vs. `output_length = '13'` for an empty `{"result":[]}` `HTTP 200`).
- **`glide.parameter.dump.table_denylist` Inheritance**: Contains **155 tables** on stock Brazil and **inherits down table hierarchies** (e.g., `discovery_credentials` → `api_key_credentials`). URL query strings are stripped from `syslog_transaction` for denylisted tables (including `sys_user`, `sys_audit`, `sys_connection`, `discovery_credentials`, `sys_attachment`, `kb_knowledge`, `sys_email`, `sys_journal_field`).
- **Node Log Downloads (`v_logfiles`)**: Download via `/download_file.do?sysparm_parent=logs&sysparm_child=<filename>` with an active admin session cookie (**not** `/download_logs.do`, which returns 0 bytes).
- **`security_log_0.txt` (`SECLOG`) Coverage**: Logs `USER_CREATED`, `PASSWORD_RESET`, `LOGIN_SUCCESS`/`LOGIN_FAILURE`, `BACKGROUND_SCRIPT_EXECUTION`, `VALIDATED_PAYLOAD_EXECUTION`, `HTTP_OUTBOUND_REQUEST`, `GLIDE_RECORD_ACCESS`, `PPROCESS_ACCESS_DENIED`, and `sys_user_has_role` inserts/deletes (even under `setWorkflow(false)` when `sys_audit_role` stays empty). Omits REST Table API `403` read denials and GraphQL queries.
- **`sys_audit` & `sys_audit_delete` Behavior**: Write-only (stateless reads write zero rows). Server-side `setWorkflow(false)` suppresses recursive `sys_audit`/`sys_audit_delete`, whereas `/sys.scripts.do` still records verbatim executed source in `syslog` (`source=ScriptBackgroundCheck`), `syslog_transaction.url`, and `sys_script_execution_history`.
- **GraphQL Blind Spot (`now/graphql`)**: Zero GraphQL query log tables exist in `sys_db_object`. Even with `glide.graphql.debug = true`, `localhost_log` prints only the query AST and `graphql_fields="GlideRecord_Query/<table>"` while still replacing `queryConditions` with `<scrubbed>`.
- **Zing Global Search (`ts_query`)**: `/textsearch.do` (no underscore!) → `/$sn_global_search_results.do` → `/api/now/globalsearch/search` (Cookie + `X-UserToken` from `g_ck`) is the only path populating `ts_query`; Table API `123TEXTQUERY321` bypasses `ts_query`.

---

## Wave 2 Ordered Technique Queue

Derived from [Writing TRRs for TSI](https://thrivingdefense.com/methodology/Writing-TRRs-for-TSI). Work sequentially, **one branch per TRR off `main`**:

1. **`snow-t1526` — `T1526` (Cloud Service Discovery)**
   - **Scope**: Enumerating connected SaaS/cloud integrations, Connection & Credential Aliases (`sys_alias`, `sys_connection`, `http_connection`), OAuth registrations (`oauth_entity`), outbound REST/SOAP definitions (`sys_rest_message`, `sys_rest_message_fn`, `sys_soap_message`), IntegrationHub spokes, and SSO/IdP configs (`sso_properties`, `saml2_update1_properties`, `oidc_provider`).
   - **MECE Boundary**: Separate from `T1552` (extracting credential secrets) and `T1018` (discovering MID Servers & CMDB hosts).
   - **Safety**: Read-only bounded queries (`sysparm_limit=5`).

2. **`snow-t1087-004` — `T1087.004` (Account Discovery: Cloud Account)**
   - **Scope**: Enumerating `sys_user`, `sys_user_delegate`, `sys_user_grmember`, and `api_key`/`oauth_credential` metadata across Table API (note `sys_user` is on `table_denylist`), Service Portal (`/api/now/sp`), Global Search (`ts_query`), GraphQL, URL Exports (`sys_user_list.do?CSV`/`JSONv2`), SOAP, and Background Scripts.
   - **Safety**: Read-only bounded queries (`sysparm_limit=5`).

3. **`snow-t1069-003` — `T1069.003` (Permission Groups Discovery: Cloud Groups)**
   - **Scope**: Enumerating `sys_user_group`, `sys_user_role`, `sys_user_role_contains` (role inheritance), `sys_group_has_role`, `sys_security_acl`, and `sys_security_acl_role` across REST/Aggregate/Batch/GraphQL/URL Exports/SOAP/Background Scripts. Verify `itil` vs `admin` readability and `table_denylist` behavior.
   - **Safety**: Read-only bounded queries (`sysparm_limit=5`).

4. **`snow-t1136-003` — `T1136.003` (Create Account: Cloud Account)**
   - **Scope**: Creating synthetic accounts (`sys_user`), setting local passwords, setting `web_service_access_only`/`internal_integration_user` attributes, and creating API keys (`api_key`) or OAuth clients (`oauth_entity`) via Table API, Batch API, Import Set/Transform Map, SOAP `insert`, Update Set/XML, and Background Scripts (with and without `setWorkflow(false)`).
   - **Safety**: Strictly clean up all synthetic `atomic_t1136_*` accounts, keys, and OAuth/import artifacts immediately.

5. **`snow-t1556-009` — `T1556.009` (Modify Authentication Process: Conditional Access Policies)**
   - **Scope**: Adaptive Authentication (`auth_policy`, `auth_policy_context`, `auth_policy_condition`), IP Access Control (`ip_access`), Multi-Provider SSO/local fallback properties (`sso_properties`, `sys_properties`), and REST API Access Policies (`sys_api_access_policy`).
   - **Strict Safety Rule**: **NEVER** lock out admin or disable active instance authentication. Test only with isolated/disabled synthetic policies or RFC 5737 `203.0.113.99` test rules, and revert immediately in `finally:` blocks and `cleanup_command`.

6. **`snow-t1053` — `T1053` (Scheduled Task/Job)**
   - **Scope**: `sysauto_script`, `sysauto_report`, `sys_trigger`, `scheduled_import_set`, and Flow Designer timer triggers via Table API, Batch API, Background Script, and XML/Update Set.
   - **Safety**: Use synthetic `ATOMIC_T1053_*` jobs with harmless `gs.info(...)` payloads and `active=false` (or a single one-shot run), then delete immediately.

7. **`snow-t1546` — `T1546` (Event Triggered Execution)**
   - **Scope**: Business Rules (`sys_script`), Script Actions (`sysevent_script_action`), Inbound Email Actions (`sysevent_in_email_action`), and Record-Triggered Flows (`sys_hub_flow`).
   - **Safety**: Scope synthetic `ATOMIC_T1546_*` triggers strictly to a synthetic marker record or event (`atomic.t1546.test`) with a harmless `gs.info(...)` payload, fire once, capture telemetry, and delete immediately.

---

## Per-TRR Workflow, Hygiene & Verification Gate

For each Wave 2 TRR:

1. **Branch**: `git checkout main && git checkout -b snow-<technique>`
2. **New ID**: `python3 tools/trr_lint.py --new-id`
3. **Stage 1 (`trr-hypothesize`)**: Follow `.agents/skills/trr-hypothesize/SKILL.md` to define MECE candidates `P1..Pn` and author ART YAML tests in `atomics/<ATT&CK-ID>/<ATT&CK-ID>.yaml`.
4. **Live PDI Execution & Cleanup**: Execute tests against the ServiceNow PDI, capture telemetry in gitignored `research/trr<6hex>/snow/telemetry/<candidate>/`, and verify all synthetic artifacts and temporary properties are reverted.
   - If `SNOW_ADMIN_COOKIE` is absent/expired and cookie-gated `*.do` or node-log checks cannot run, tag those claims `[?]` rather than fabricating proof.
5. **Stage 2 (`trr-assemble`)**: Follow `.agents/skills/trr-assemble/SKILL.md` to merge overlapping candidates into canonical procedures (`A/B/...`), build and render Arrows.app DDMs (`ddms/*.json` + `.png`), and assemble strictly discipline-neutral `research/trr<6hex>/snow/README.md` (no SIEM rules, no alert thresholds, no relative links to `controls/`).
6. **Defensive Controls & Sigma**: Author Sigma detection rules under `controls/sigma/<ATT&CK-ID>/` (validating multi-document YAML with `yaml.safe_load_all`) and update `controls/README.md` if applicable.
7. **Contributors Check**: Confirm with the user what real name/GitHub handle to place in `Contributors` (instead of `Research Contributor`) before finalizing/upstreaming.
8. **Verification Gate** (all must pass with 0 errors/warnings):
   ```bash
   python3 tools/trr_lint.py
   python3 tools/art_lint.py
   python3 tools/render_ddm.py --check research/trr<6hex>/snow/ddms/*.json
   python3 tools/stage_upstream.py TRR<6HEX>
   ```
   Also run a hygiene grep across tracked files to ensure zero real `.service-now.com` tenant hostnames, client IPs, API keys, passwords, or cookies exist (`dev00000.service-now.com` and `203.0.113.x` only), and ensure `git status` never tracks `telemetry/` or `env/*.env`.
9. **Commit**: Commit cleanly on the feature branch (`snow-<technique>`). Once all Wave 2 branches are finished, remove `docs/WAVE2_PLAN.md`.
