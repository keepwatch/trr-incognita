# Stage 1 Background Research: TRR22BC53 — Unsecured Credentials (ServiceNow)

- **Local ID**: `TRR22BC53`
- **External ID**: `T1552` (MITRE ATT&CK Enterprise — Credential Access: Unsecured Credentials)
- **Product / Platform**: ServiceNow (`snow`)
- **Stage**: Stage 1 (`hypothesized`) — claims marked `[?]` require empirical verification in an authorized ServiceNow test instance.

---

## 1. Prior Art & Framework Context

### MITRE ATT&CK (`T1552`)
- **Source**: MITRE ATT&CK — *Unsecured Credentials (T1552)* (`https://attack.mitre.org/techniques/T1552/`)
- **Tactic**: Credential Access
- **Summary**: Adversaries search compromised environments to find insecurely stored credentials—including plaintext passwords in configuration files, scripts, wikis, tickets, source code, private keys (`T1552.004`), and application credential stores—to escalate privileges or pivot into connected infrastructure.

### Relationship to `TRR013EE1` (`T1213` on ServiceNow)
- `TRR013EE1` (`T1213`) documents the transport interfaces used to bulk-extract records and attachments from ServiceNow (REST Table API, Batch, GraphQL, URL Export, Service Portal, Attachment API, `sys_attachment.do`, SOAP, Reports, and Background Scripts).
- `TRR22BC53` (`T1552`) focuses specifically on **how adversaries search for, enumerate, and extract secrets, credentials, tokens, and private keys** inside ServiceNow across its search indexes (Zing / Global Search), unstructured text tables, platform code/configuration tables, OAuth/certificate/credential stores, attachment metadata, ECC Queue payloads, and server-side `Password2` / Key Management Framework (KMF) decryption paths.

### Red Team & Security Research on ServiceNow Secret Hunting
- **Source**: MDSec — *When it Snows it Pours – Anatomy of a ServiceNow Red Team* (`https://www.mdsec.co.uk/2023/12/when-it-snows-it-pours-anatomy-of-a-servicenow-red-team/`)
  - Highlights searching tickets, knowledge articles, scripts, properties, MID Server queues, and credential stores for passwords, API keys, and infrastructure pivot credentials.
- **Source**: ServiceNow Documentation — *Zing Text Search (`123TEXTQUERY321`)*, *Global Text Search (`text_search.do`)*, *Key Management Framework (KMF)*, *Credentials & Connections*, *OAuth Application Registry (`oauth_entity`)*, and *ECC Queue (`ecc_queue`)*.

---

## 2. Where Secrets & Credentials Reside in ServiceNow

Adversaries hunting for sensitive material in ServiceNow target six distinct storage classes:

1. **Unstructured Operational Text (Accidental Plaintext Leaks)**:
   - Tickets (`incident`, `task`, `sc_req_item`, `change_request`), journal comments/work notes (`sys_journal_field`), knowledge articles (`kb_knowledge`), and inbound/outbound email logs (`sys_email`).
   - Frequently contain troubleshooting passwords, temporary tokens, connection strings, VPN configs, and API keys pasted by users or engineers.
2. **Platform Code & Configuration Tables (Hardcoded Developer Secrets)**:
   - Server-side JavaScript (`sys_script_include`, `sys_script`, `sys_script_fix`, `sysauto_script`, `sys_ws_operation`), client scripts (`sys_ui_script`), outbound REST/SOAP definitions (`sys_rest_message`, `sys_rest_message_fn`, `sys_soap_message`), and system properties (`sys_properties`).
   - Developers commonly store unencrypted webhook URLs, bearer tokens, Basic Auth headers, or integration passwords in `type=string` properties or inline scripts.
3. **Native Credential, OAuth & Certificate Stores**:
   - `discovery_credentials` (SSH, Windows, SNMP, AWS/Azure/GCP discovery creds; password fields use `Password2` two-way encryption).
   - `oauth_entity` & `oauth_credential` (OAuth `client_id`, `client_secret`, access/refresh tokens).
   - `sys_auth_profile_basic`, `api_key_credentials`, `sys_connection`, `sys_alias`.
   - `sys_certificate` (X.509 certificates, trust stores, Java keystores / PEM blobs).
4. **Unstructured File Attachments (`sys_attachment` / `sys_attachment_doc`)**:
   - Uploaded `.pem`, `.key`, `.pfx`, `.p12`, `.env`, `.kdbx`, `kubeconfig`, SSH private keys, credential spreadsheets, and architecture PDFs attached to tickets or KB articles.
5. **External Communication Channel Queue (`ecc_queue`) & MID Server Config (`ecc_agent_property`)**:
   - Transient XML request/response payloads exchanged between ServiceNow and MID Servers (probes, PowerShell/SSH orchestration commands, REST/SOAP responses) that may leak credentials or tokens in XML `payload` fields.
6. **Two-Way Encrypted `Password2` Fields (KMF / `getDecryptedValue()`)**:
   - ServiceNow deprecated legacy 3DES `GlideEncrypter` in favor of AES-256-GCM **Key Management Framework (KMF)** cryptographic modules (`cm_glide_encrypter`) and `GlideElement.getDecryptedValue()` / `sn_credential.CredentialsAccessor`.
   - KMF introduces Module Access Policies (`sys_kmf_*`) that can gate and audit decryption attempts across scopes `[?]`.

---

## 3. Native Search & Secret-Hunting Telemetry Surfaces (Theorized)

| Telemetry Source | Table / Mechanism | Theorized Coverage for Secret Hunting (`T1552`) | Theorized Caveats / Open Questions (`[?]`) |
| --- | --- | --- | --- |
| **Global / Text Search Logs** | `ts_query`, `ts_query_kb` | Records exact user search strings (`search_term`, `user`, `results`) entered in Global Search (`text_search.do`) or Knowledge Search. | Does `text_search.do` write to `ts_query` on Brazil? Does Table API `123TEXTQUERY321=<term>` write to `ts_query`, or bypass it completely? `[?]` |
| **Transaction Logs** | `syslog_transaction` | Records inbound HTTP search/enumeration URIs (`url`, `type`, `sys_created_by`, `output_length`). | **Denylist blind spot**: From `TRR013EE1`, `glide.parameter.dump.table_denylist` strips query strings (including secret keywords like `LIKEpassword` or `.pem`) on `kb_knowledge`, `sys_journal_field`, `sys_email`, `sys_attachment`, `discovery_credentials`, and `sys_connection` — whereas non-denylisted tables (`incident`, `sys_properties`, `sys_script_include`, `oauth_entity`, `sys_certificate`, `ecc_queue` `[?]`) may expose exact attacker search terms in `url`! |
| **KMF Cryptographic / Security Logs** | `sys_kmf_*` / `syslog` `[?]` | May audit or block `getDecryptedValue()` / `GlideEncrypter` decryption attempts on `Password2` fields. | Need to check exact KMF audit/policy tables on Brazil and test whether `GlideEncrypter` is removed and whether `getDecryptedValue()` succeeds or logs in `sys.scripts.do` `[?]`. |
| **Background Script Audit** | `syslog` (`ScriptBackgroundCheck`) + `sys_script_execution_history` | Proven in `TRR013EE1`: records verbatim server-side scripts (exposing `GlideRecord`, secret regexes, and `getDecryptedValue()` calls). | Covers `sys.scripts.do`; verify whether `sys_script_fix` or other script execution paths differ. |
| **Field Audit Logs** | `sys_audit` | Write-only — silent (`0` rows) on all read/search queries. | Only fires if an adversary modifies a script, property, or KMF policy. |
