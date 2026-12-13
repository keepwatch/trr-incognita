# Stage 1 Hypotheses: TRR22BC53 — Unsecured Credentials (ServiceNow)

- **Local ID**: `TRR22BC53`
- **External ID(s)**: `T1552` (Unsecured Credentials)
- **Product / Platform**: ServiceNow (`snow`)
- **Status**: `hypothesized`

## Scope & Boundaries

- **In scope**: Searching for, enumerating, and extracting cleartext or decryptable credentials, API keys, OAuth secrets, private keys, and sensitive configuration secrets stored inside ServiceNow (across Global/Zing search, unstructured operational tables, platform scripts/properties, credential/OAuth/certificate stores, attachment metadata, ECC Queue payloads, and server-side `Password2` decryption).
- **Out of scope**:
  - Initial authentication, credential stuffing, or stealing ServiceNow browser cookies (`T1078`, `T1539`).
  - Bulk repository data extraction mechanics already modeled in `TRR013EE1` (`T1213`) except where a specific search/obfuscation interface (`P8`) hides secret-search predicates.
  - Extracting credentials from a MID Server host filesystem (`config.xml` / keystore on the OS host).

---

## MECE Candidate Procedures (`P1`–`P8`)

Temporary IDs (`P1`–`P8`) partition ServiceNow's secret-hunting surface by distinct search engine, target credential store/ACL boundary, or decryption/evasion mechanism. Overlapping paths will be consolidated after lab execution in Stage 2.

| Candidate | Proposed Name | Execution Surface / Target Tables | Required Privileges | Expected Overlap / Merge Suspect | Paired ART Test |
| --- | --- | --- | --- | --- | --- |
| `P1` | Global / Zing UI Full-Text Secret Search | `GET /text_search.do?sysparm_search=<keyword>` (UI / session cookie) | Standard authenticated user (`itil` / `snc_internal`) | Compare `ts_query` + `syslog_transaction` vs. `P2` (`123TEXTQUERY321`) | `T1552` Test #1 |
| `P2` | Table API Zing (`123TEXTQUERY321`) & Substring (`LIKE`) Search on Unstructured Tables | `GET /api/now/table/{incident\|sys_journal_field\|kb_knowledge\|sys_email}` with `123TEXTQUERY321` / `LIKE` | Valid user + table Read ACL | Suspect merge across `123TEXTQUERY321` vs. `LIKE` unless `123TEXTQUERY321` writes `ts_query`; compare denylisted vs. non-denylisted tables | `T1552` Test #2 & #3 |
| `P3` | Platform Code & System Property Secret Enumeration | `GET /api/now/table/{sys_script_include\|sys_script\|sys_properties\|sys_rest_message_fn}` with keyword filters | Developer / `admin` / misconfigured Read ACL | Suspect merge with `P2` in `syslog_transaction` **unless** non-denylisted code/config tables + distinct ACL boundary justify separation | `T1552` Test #4 |
| `P4` | Native Credential, OAuth & Certificate Store Enumeration | `GET /api/now/table/{discovery_credentials\|oauth_entity\|sys_auth_profile_basic\|sys_certificate\|sys_connection}` | `admin` / `credential_admin` / `oauth_admin` (test `itil` ACL boundary too!) | Distinct high-privilege credential-store ACL boundary & `Password2` masking behavior | `T1552` Test #5 |
| `P5` | Attachment Metadata Secret-Filename Hunting | `GET /api/now/table/sys_attachment?sysparm_query=file_nameENDSWITH.pem^OR...` | Valid user (`itil`) + `sys_attachment` Read ACL | Compare against `P2` (`sys_attachment` is on `table_denylist`, stripping `.pem`/`.key`/`password` filter terms!) | `T1552` Test #6 |
| `P6` | ECC Queue & MID Server Payload Secret Harvesting | `GET /api/now/table/ecc_queue` & `ecc_agent_property` with `payloadLIKE...` | `mid_server` / `admin` (test `itil` boundary too!) | Distinct transient orchestration queue; check if `ecc_queue` is on `table_denylist` | `T1552` Test #7 |
| `P7` | Server-Side Secret Sweep & `Password2` / KMF Decryption | `POST /sys.scripts.do` using `GlideRecord` + `getDecryptedValue()` / `GlideEncrypter` | `admin` (plus KMF roles if enforced `[?]`) | Distinct privileged internal decryption path; verify KMF policy/audit logs on Brazil | `T1552` Test #8 |
| `P8` | Opaque-Envelope Secret Search (Batch / GraphQL) | `POST /api/now/v1/batch` or `POST /api/now/graphql` querying `incident` / `sys_properties` with secret keywords | Valid user + Batch / GraphQL policy | Distinct evasion path hiding secret-search predicates even on **non-denylisted** tables (`incident`, `sys_properties`) | `T1552` Test #9 |

---

## Detailed Candidate Breakdown & Theorized Telemetry

### `P1`: Global / Zing UI Full-Text Secret Search
- **Mechanics**: Adversary uses ServiceNow's Global Search (`GET /text_search.do?sysparm_search=<secret_keyword>`) with an authenticated browser session cookie to sweep across all Zing-indexed tables simultaneously (incidents, tasks, KB articles, catalog items) for terms like `password`, `AKIA`, `PRIVATE KEY`, or `client_secret`.
- **Theorized Telemetry**:
  - `syslog_transaction`: `url=/text_search.do?sysparm_search=<keyword>` (verify if query term is preserved `[?]`).
  - `ts_query`: Records `search_term`, `user`, `results` `[?]`.
- **Distinguishing Signal**: Distinct multi-table Zing search processor; confirms whether `ts_query` captures attacker secret-search keywords.

### `P2`: Table API Zing (`123TEXTQUERY321`) & Substring (`LIKE`) Search on Unstructured Tables
- **Mechanics**: Adversary automates keyword searches over REST Table API using either the Zing full-text operator (`sysparm_query=123TEXTQUERY321=password`) or SQL substring matching (`short_descriptionLIKEpassword^ORdescriptionLIKEpassword`) against `incident` (non-denylisted) and `sys_journal_field` / `kb_knowledge` / `sys_email` (denylisted).
- **Theorized Telemetry**:
  - `syslog_transaction`: `type=rest`. On `incident`, `url` should **preserve** the attacker's exact secret search terms (`123TEXTQUERY321=password` / `LIKEpassword`); on `sys_journal_field`, `kb_knowledge`, and `sys_email` (in `glide.parameter.dump.table_denylist`), `url` strips the search terms `[?]`.
  - `ts_query`: Theorized **bypassed** by Table API `123TEXTQUERY321` `[?]`.
- **Distinguishing Signal**: Tests whether `123TEXTQUERY321` via Table API logs to `ts_query` and verifies the denylist visibility gap between `incident` and `sys_journal_field`/`sys_email`.

### `P3`: Platform Code & System Property Secret Enumeration
- **Mechanics**: Adversary queries `sys_script_include`, `sys_script`, `sys_properties`, and `sys_rest_message_fn` for hardcoded credentials (`password`, `secret`, `token`, `Bearer`, `AKIA`, `api_key`).
- **Theorized Telemetry**:
  - `syslog_transaction`: `type=rest`. Verify whether `sys_script_include`, `sys_script`, `sys_properties`, and `sys_rest_message_fn` are absent from `glide.parameter.dump.table_denylist` (leaving the attacker's search predicates visible in `syslog_transaction.url` `[?]`).
  - Verify ACL behavior: which of these tables can an `itil` user read vs. `admin`? `[?]`

### `P4`: Native Credential, OAuth & Certificate Store Enumeration
- **Mechanics**: Adversary queries `discovery_credentials`, `oauth_entity`, `oauth_credential`, `sys_auth_profile_basic`, `api_key_credentials`, `sys_certificate`, and `sys_connection` via Table API.
- **Theorized Telemetry**:
  - `syslog_transaction`: `type=rest`. `discovery_credentials` and `sys_connection` are on `glide.parameter.dump.table_denylist`; verify `oauth_entity`, `sys_auth_profile_basic`, and `sys_certificate` `[?]`.
  - Verify what fields are returned cleartext vs. encrypted (`Password2`) vs. redacted by ACLs for `itil` vs. `admin` `[?]`.

### `P5`: Attachment Metadata Secret-Filename Hunting
- **Mechanics**: Adversary searches `sys_attachment` for secret-bearing file extensions and names (`.pem`, `.key`, `.pfx`, `.p12`, `.env`, `.kdbx`, `password`, `secret`, `credential`) across all parent tables before downloading matches.
- **Theorized Telemetry**:
  - `syslog_transaction`: `type=rest`, `url=/api/now/table/sys_attachment` — because `sys_attachment` is in `glide.parameter.dump.table_denylist`, the `.pem`/`.key`/`password` filter terms are theorized to be **stripped** `[?]`.

### `P6`: ECC Queue & MID Server Payload Secret Harvesting
- **Mechanics**: Adversary queries `ecc_queue` (`payloadLIKEpassword^ORpayloadLIKEtoken^ORpayloadLIKEAuthorization`) and `ecc_agent_property` to harvest cleartext credentials or tokens captured in MID Server probe/command XML payloads.
- **Theorized Telemetry**:
  - `syslog_transaction`: `type=rest`. Verify whether `ecc_queue` is readable by `itil` vs. `admin` and whether `ecc_queue` preserves or strips query parameters in `syslog_transaction.url` `[?]`.

### `P7`: Server-Side Secret Sweep & `Password2` / KMF Decryption
- **Mechanics**: Privileged adversary (`admin`) executes a server-side script via `/sys.scripts.do` that (a) sweeps tables with `GlideRecord` and (b) attempts to decrypt a `Password2` field on a synthetic test record via `gr.<field>.getDecryptedValue()` and deprecated `new GlideEncrypter().decrypt(...)`.
- **Theorized Telemetry**:
  - `syslog` (`source=ScriptBackgroundCheck`), `syslog_transaction` (`type=other`), and `sys_script_execution_history` (all proven in `TRR013EE1`).
  - **Key KMF question**: Does `GlideEncrypter` still exist on Brazil? Does `getDecryptedValue()` succeed on a `Password2` field or get blocked by a KMF Module Access Policy, and do any KMF audit tables (`sys_kmf_*` / `syslog`) log the decryption attempt? `[?]`

### `P8`: Opaque-Envelope Secret Search (Batch / GraphQL)
- **Mechanics**: Adversary wraps secret-keyword searches against **non-denylisted** tables (`incident`, `sys_properties`, `sys_script_include`) inside `POST /api/now/v1/batch` or `POST /api/now/graphql` (`GlideRecord_Query` with `conditions: "short_descriptionLIKEpassword"`).
- **Theorized Telemetry**:
  - `syslog_transaction`: Logs only `type=batch_rest` (`url=/api/now/v1/batch?`) or `type=rest` (`url=/api/now/graphql?`), completely concealing BOTH the target table AND the secret-hunting keywords even on tables NOT in `glide.parameter.dump.table_denylist` `[?]`.

---

## Open Verification Questions (`[?]`) for Lab Execution

1. `[?]` **`P1` vs. `P2` (`ts_query` visibility)**: Does `/text_search.do?sysparm_search=<term>` write attacker search terms to `ts_query` (and `syslog_transaction.url`), and does Table API `123TEXTQUERY321=<term>` bypass `ts_query`?
2. `[?]` **ACL exposure for low-privilege (`itil`) vs. `admin`**: Which secret-bearing tables (`sys_journal_field`, `sys_email`, `sys_properties`, `sys_script_include`, `sys_script`, `sys_rest_message_fn`, `oauth_entity`, `sys_auth_profile_basic`, `discovery_credentials`, `sys_certificate`, `ecc_queue`) return records to an `itil` user on stock Brazil?
3. `[?]` **Denylist coverage across secret tables**: Which of `sys_properties`, `sys_script_include`, `oauth_entity`, `sys_auth_profile_basic`, `sys_certificate`, and `ecc_queue` retain vs. strip secret-search query strings in `syslog_transaction.url`?
4. `[?]` **`Password2` field responses over REST (`P4`)**: When `admin` queries `discovery_credentials`, `oauth_entity`, or `sys_auth_profile_basic` over REST Table API, are secret fields returned as encrypted ciphertext, masked, blank, or cleartext?
5. `[?]` **KMF decryption behavior on Brazil (`P7`)**: Against a harmless synthetic `Password2` test record (`sys_auth_profile_basic` or `discovery_credentials`), does `new GlideEncrypter().decrypt(...)` fail/throw, does `gr.password.getDecryptedValue()` succeed or trigger KMF Module Access Policy blocking, and which KMF audit/log tables record it?
6. `[?]` **GraphQL `conditions` secret search (`P8`)**: Can an `itil` user run `GlideRecord_Query` with `conditions: "short_descriptionLIKE..."` on `incident` or `sys_properties` while keeping the search keywords completely absent from `syslog_transaction` and `ts_query`?
