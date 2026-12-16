# Unsecured Credentials (ServiceNow)

## Metadata

| Key | Value |
| --- | --- |
| ID | TRR22BC53 |
| External IDs | [T1552] |
| Tactics | Credential Access |
| Platforms | ServiceNow |
| Contributors | Research Contributor |

### Scope Statement

This report covers searching for, enumerating, and extracting cleartext or
decryptable credentials, API keys, OAuth secrets, private keys, and sensitive
configuration secrets stored inside a ServiceNow instance through Global Zing
search, the REST Table API, native credential stores, server-side background
scripts, the REST Batch API, and the GraphQL API. Initial compromise of
ServiceNow sessions or API keys, general bulk repository collection, and
extracting credentials from a MID Server host operating system are out of
scope.

Empirical telemetry observations in this report were validated against a
ServiceNow Brazil release instance under default instance logging and Key
Management Framework (KMF) settings.

## Technique Overview

ServiceNow operates as [Trusted Service Infrastructure (TSI)][tsi-ref] across
IT service management, workflow orchestration, cloud discovery, and enterprise
integration pipelines. Because ServiceNow connects directly to cloud providers,
directory services, CI/CD pipelines, and internal network infrastructure while
also hosting human-authored tickets, work notes, knowledge articles, emails,
and file attachments, an instance routinely accumulates two distinct classes
of credentials:

- **Ad-hoc cleartext secrets**: Passwords, API tokens, bearer headers, private
  keys, and temporary credentials pasted by engineers into incident
  descriptions, journal work notes (`sys_journal_field`), knowledge articles
  (`kb_knowledge`), email bodies (`sys_email`), attachment files
  (`sys_attachment`), platform scripts (`sys_script_include`, `sys_script`),
  system properties (`sys_properties`), REST message templates
  (`sys_rest_message_fn`), and MID Server XML queue payloads (`ecc_queue`).
- **Managed platform credentials**: Service accounts, SSH keys, API keys, OAuth
  client secrets, basic authentication profiles, and certificates stored in
  ServiceNow's dedicated credential tables (`discovery_credentials`,
  `api_key_credentials`, `sys_auth_profile_basic`, `oauth_entity`,
  `oauth_credential`, `sys_certificate`, `sys_connection`).

As highlighted in red team research such as [MDSec's ServiceNow
study][mdsec-snow], adversaries with a stolen browser cookie, compromised user
account, or REST API key can search across these surfaces without touching a
corporate endpoint. Depending on the interface invoked, ServiceNow evaluates
different search engines, access-control layers, cryptographic decryption
paths, and parameter-redaction rules, creating sharp differences in native
telemetry visibility.

## Technical Background

### Secret Storage and Field Encryption Architecture

ServiceNow stores secrets across both unencrypted string columns and
KMF-encrypted `Password2` columns (`sys_dictionary.internal_type=password2`):

- **Plaintext `string` columns**: Incident descriptions, journal comments,
  scripts, system properties, ECC Queue XML payloads, and several fields inside
  dedicated credential tables—including `discovery_credentials.ssh_private_key`,
  `oauth_credential.token`, and `sys_certificate.pem_certificate`—are stored as
  plain `string` columns without `Password2` encryption.
- **`Password2` encrypted columns**: Fields such as
  `discovery_credentials.password`, `discovery_credentials.ssh_passphrase`,
  `api_key_credentials.api_key`, `sys_auth_profile_basic.password`,
  `oauth_entity.client_secret`, and `sys_certificate.key_store_password` are
  encrypted at rest under ServiceNow's [Key Management Framework
  (KMF)][snow-kmf] using cryptographic module
  `global.com_glide_web_service_consumer_glideencrypter`.

A critical architectural asymmetry exists between how the REST Table API and
server-side scripts handle `Password2` fields on ServiceNow Brazil:

- **REST Table API transparent decryption**: When an authorized privileged
  principal (`admin`) reads a `Password2` field via `GET /api/now/table/<table>`
  with default parameters (`sysparm_display_value=false`), the platform REST
  serialization layer transparently decrypts the `Password2` field and returns
  the plaintext secret in JSON. When `sysparm_display_value=all` is supplied,
  `display_value` is masked as `**********`, while `value` still contains the
  decrypted plaintext. No KMF denial or `syslog` error is generated.
- **Server-side script KMF enforcement**: When an `admin` executes an ad-hoc
  Background Script via `POST /sys.scripts.do`, `gr.getValue('<field>')`
  returns raw KMF ciphertext rather than plaintext. Calling
  `gr.<field>.getDecryptedValue()` triggers a KMF Module Access Policy denial
  (`Access Denied to cryptographic module ... KB1112530`) unless explicitly
  authorized by a `security_admin` caller policy, and calling the deprecated
  `new GlideEncrypter().decrypt(...)` throws a `java.lang.SecurityException`
  (`KB1320986`).

### Access Control Boundaries (`itil` vs. `admin`)

Empirical testing across 18 secret-bearing tables on stock ServiceNow Brazil
confirms distinct Access Control List (`sys_security_acl`) boundaries between
a standard `itil` user and an `admin`:

| Table | `itil` REST Outcome | `admin` REST Outcome |
| --- | --- | --- |
| `incident` | `HTTP 200` (rows) | `HTTP 200` (rows) |
| `kb_knowledge` | `HTTP 200` (ACL-scoped) | `HTTP 200` |
| `sys_journal_field` | `HTTP 200` (ACL-scoped) | `HTTP 200` |
| `sys_email` | `HTTP 200` (ACL-scoped) | `HTTP 200` |
| `sys_attachment` | `HTTP 200` (ACL-scoped) | `HTTP 200` |
| `sys_script_include` | `HTTP 403` | `HTTP 200` |
| `sys_script` | `HTTP 403` | `HTTP 200` |
| `sys_properties` | `HTTP 200` (0 rows) | `HTTP 200` |
| `sys_rest_message_fn` | `HTTP 403` | `HTTP 200` |
| `ecc_queue` | `HTTP 403` | `HTTP 200` |
| `ecc_agent_property` | `HTTP 403` | `HTTP 200` |
| `discovery_credentials` | `HTTP 403` | `HTTP 200` (plaintext `Password2`) |
| `api_key_credentials` | `HTTP 403` | `HTTP 200` |
| `sys_connection` | `HTTP 403` | `HTTP 200` |
| `sys_auth_profile_basic` | `HTTP 403` | `HTTP 200` (plaintext `Password2`) |
| `oauth_entity` | `HTTP 200` (metadata); `403` (`client_secret`) | `HTTP 200` (plaintext `Password2`) |
| `oauth_credential` | `HTTP 200` (0 rows) | `HTTP 200` |
| `sys_certificate` | `HTTP 200` (0 rows) | `HTTP 200` |

### Native Telemetry Surfaces

Four native ServiceNow database log tables govern visibility into credential
searching and extraction:

- **`syslog_transaction`**: Logs inbound HTTP requests (`sys_created_by`,
  `type`, `url`, `http_response_code`, `output_length`, `remote_ip`,
  `session`). JSON POST request bodies for Batch and GraphQL are never
  recorded. Empirically on Brazil, when a low-privilege (`itil`) REST Table API
  query is blocked by a table ACL (`HTTP 403` returned to the client),
  **`syslog_transaction.http_response_code` still records `200`** while
  `syslog`, `sysevent`, and per-node `security_log_0.txt` (`SECLOG`) record
  zero entries; the only database-level indicator that the access failed is
  **`output_length=0`** (compared to `output_length=13` for an empty
  `{"result":[]}` `HTTP 200` row-filtered response).
- **`ts_query`**: Records Global Search queries (`search_term`, `user`,
  `sys_created_by`). Empirically populated only via
  `/api/now/globalsearch/search` and completely bypassed by Table API
  `123TEXTQUERY321`, Table API `LIKE`, Batch API, GraphQL, and Background
  Scripts.
- **`syslog`**: Records platform and script log messages (`source`, `level`,
  `message`). Background script execution logs verbatim source under
  `source=ScriptBackgroundCheck`, while KMF decryption denials emit `level=2`
  errors under `source=com.glide.ui.ServletErrorListener`.
- **`sys_script_execution_history`**: Records executed Background Scripts
  (`executed_by`, `script`, `transaction`). Stateless Table API, Global Search,
  Batch, and GraphQL reads generate zero `sys_audit` rows.
- **Absence of GraphQL database logs and debug predicate scrubbing**: An
  audit of `sys_db_object` on Brazil confirms zero GraphQL query log tables
  exist in the database (all six GraphQL tables store schema and resolver
  definitions), and `security_log_0.txt` omits GraphQL executions. Enabling
  `glide.graphql.debug=true` writes diagnostic output exclusively to per-node
  JVM text logs (`localhost_log`), exposing the query name, resolver table
  (`graphql_fields="GlideRecord_Query/<table>"`), and selected columns, while
  still replacing the `queryConditions` filter value with `<scrubbed>`.

### Query Parameter Redaction (`glide.parameter.dump.table_denylist`)

Query-string visibility in `syslog_transaction.url` for REST Table API requests
is controlled by the editable `sys_properties` record
`glide.parameter.dump.table_denylist` (155 comma-separated tables by default on
Brazil). When a table is covered by this property, ServiceNow strips all URL
query parameters (`sysparm_query`, `sysparm_fields`, `sysparm_limit`) before
writing `syslog_transaction.url`, logging only `/api/now/table/<table>`.

Two architectural behaviors govern how this redaction behaves in practice:

- **Table-hierarchy inheritance**: Denylist suppression inherits from parent
  tables to child tables. For example, `api_key_credentials` is not listed
  explicitly in the default property string, yet its query strings are stripped
  because it extends `discovery_credentials`.
- **Opt-in debug logging does not override DB redaction**: Enabling
  `glide.rest.debug=true` leaves `syslog_transaction.url` stripped and writes
  zero REST debug rows to `syslog`; verbose REST debug output goes only to
  per-node JVM `localhost_log` files. Modifying
  `glide.parameter.dump.table_denylist` directly in `sys_properties` alters
  which tables retain URL parameters in `syslog_transaction.url`.

Across the 18 tested secret-bearing tables on stock Brazil, default redaction
divides as follows:

| Parameter Visibility in `syslog_transaction.url` | Tested Tables |
| --- | --- |
| **Stripped (denylisted or inherited)** | `kb_knowledge`, `sys_journal_field`, `sys_email`, `sys_attachment`, `discovery_credentials`, `api_key_credentials` *(inherited)*, `sys_connection` |
| **Preserved verbatim (including on `HTTP 403` denials)** | `incident`, `sys_script_include`, `sys_script`, `sys_properties`, `sys_rest_message_fn`, `ecc_queue`, `ecc_agent_property`, `sys_auth_profile_basic`, `oauth_entity`, `oauth_credential`, `sys_certificate` |

## Procedures

| ID | Title | Tactic |
| --- | --- | --- |
| TRR22BC53.SNOW.A | Global Zing Full-Text Secret Search | Credential Access |
| TRR22BC53.SNOW.B | REST Table API Cleartext Secret Search | Credential Access |
| TRR22BC53.SNOW.C | REST Table API Credential Store Extraction | Credential Access |
| TRR22BC53.SNOW.D | Server-Side Background Script Secret Sweep and Explicit `Password2` Decryption | Credential Access |
| TRR22BC53.SNOW.E | REST Batch API Opaque-Envelope Secret Search | Credential Access |
| TRR22BC53.SNOW.F | GraphQL API Opaque-Envelope Secret Search | Credential Access |

### Procedure A: Global Zing Full-Text Secret Search (TRR22BC53.SNOW.A)

An adversary with an authenticated ServiceNow browser session (`Cookie` plus
`X-UserToken` extracted from page `g_ck`) invokes ServiceNow's multi-table
[Zing Global Search][snow-zing] interface to sweep across all text-indexed
tables—such as incidents, tasks, knowledge articles, and catalog items—for
high-signal credential keywords (`password`, `secret`, `AKIA`, `PRIVATE KEY`,
`client_secret`). Navigating to `/textsearch.do?sysparm_search=<keyword>`
redirects to `/$sn_global_search_results.do?sysparm_search=<keyword>`, which
triggers the backend Global Search REST endpoint at
`GET /api/now/globalsearch/search?sysparm_search=<keyword>` (note that
`/text_search.do` with an underscore is not the Zing search processor and does
not invoke Global Search).

#### Detection Data Model

![TRR22BC53.SNOW.A Detection Data Model](ddms/trr22bc53_snow_a.png)

In lab validation, `/textsearch.do` and `/$sn_global_search_results.do` logged
`syslog_transaction` entries (`type=form`) with `sysparm_search=password`
preserved verbatim, and `/api/now/globalsearch/search` logged both a
`syslog_transaction` entry (`type=rest`,
`url=/api/now/globalsearch/search?sysparm_search=password`,
`output_length=28055`) and a matching **`ts_query`** record containing
`search_term="password"`, `user`, and `sys_created_by`. This is the only
tested procedure that populates `ts_query`.

### Procedure B: REST Table API Cleartext Secret Search (TRR22BC53.SNOW.B)

An adversary with a valid REST credential (`x-sn-apikey`, OAuth bearer token,
or session cookie) queries individual ServiceNow tables directly via
`GET /api/now/table/<table>?sysparm_query=<predicate>` using either the
internal Zing full-text operator (`123TEXTQUERY321=<keyword>`) or SQL substring
and suffix operators (`LIKE`, `ENDSWITH`). This procedure consolidates five
Stage-1 search patterns that share the exact same REST Table API handler and
telemetry pipeline:

- **Zing Table API search (`123TEXTQUERY321`)**: Runs full-text keyword search
  directly against an indexed table (`incident`, `kb_knowledge`).
- **Unstructured operational text search**: Searches ticket descriptions, work
  notes, and emails (`incident`, `sys_journal_field`, `sys_email`).
- **Attachment filename hunting**: Searches `sys_attachment` for sensitive
  extensions and names (`.pem`, `.key`, `.pfx`, `.env`, `password`, `secret`)
  prior to binary download.
- **Platform code and property search** (privileged): Searches
  `sys_script_include`, `sys_script`, `sys_properties`, and
  `sys_rest_message_fn` for hardcoded tokens and keys.
- **ECC Queue and MID Server search** (privileged): Searches `ecc_queue` XML
  payloads (`payloadLIKEpassword`) and `ecc_agent_property`.

#### Detection Data Model

![TRR22BC53.SNOW.B Detection Data Model](ddms/trr22bc53_snow_b.png)

Every invocation emits a `syslog_transaction` row with `type=rest`, leaves
`sys_audit` empty, and **bypasses `ts_query` completely** (even when using
`123TEXTQUERY321`). Whether the search predicate appears in
`syslog_transaction.url` follows the table-level rules documented in
*Query Parameter Redaction* above. When a low-privilege (`itil`) caller probes
a restricted table and receives `HTTP 403`, `syslog_transaction` still records
`http_response_code=200` with **`output_length=0`** (while preserving the query
string on non-denylisted tables), and `syslog` and `sysevent` emit zero rows.

### Procedure C: REST Table API Credential Store Extraction (TRR22BC53.SNOW.C)

An adversary with privileged REST access (`admin`, `credential_admin`, or
`oauth_admin`) queries ServiceNow's dedicated credential, OAuth, and
certificate stores over the [REST Table API][snow-table-api]:
`discovery_credentials`, `api_key_credentials`, `sys_auth_profile_basic`,
`oauth_entity`, `oauth_credential`, `sys_certificate`, and `sys_connection`.
Unlike Procedure B's cleartext string searches, reading these tables invokes an
additional essential platform operation: transparent server-side KMF decryption
of `Password2` fields during JSON response serialization.

#### Detection Data Model

![TRR22BC53.SNOW.C Detection Data Model](ddms/trr22bc53_snow_c.png)

Lab validation using temporary synthetic records in `sys_auth_profile_basic`,
`discovery_credentials`, and `oauth_entity` proved that `admin` REST Table API
reads return `Password2` values **in cleartext** in the JSON `value` field
(even when `sysparm_display_value=all` masks `display_value` as `**********`),
while `discovery_credentials.ssh_private_key`, `oauth_credential.token`, and
`sys_certificate.pem_certificate` are stored as unencrypted `string` columns.
This transparent decryption generates **zero `syslog` errors, zero KMF denial
logs, and zero `sys_audit` read entries**. In `syslog_transaction`
(`type=rest`), URL parameter visibility follows *Query Parameter Redaction*
above (including parent-to-child denylist inheritance from
`discovery_credentials` to `api_key_credentials`). Low-privilege (`itil`)
accounts can read `oauth_entity` metadata (`sys_id`, `name`) but receive
`HTTP 403` when requesting `client_secret` or reading restricted credential
tables, logged in `syslog_transaction` with `http_response_code=200` and
`output_length=0`.

### Procedure D: Server-Side Background Script Secret Sweep and Explicit `Password2` Decryption (TRR22BC53.SNOW.D)

An adversary with `admin` UI session privileges (`Cookie` plus CSRF
`sysparm_ck`) submits server-side JavaScript to `/sys.scripts.do` to sweep
tables using `GlideRecord` (which bypasses table and field ACLs) or to attempt
explicit decryption of `Password2` fields via `gr.<field>.getDecryptedValue()`
or the legacy `new GlideEncrypter().decrypt(...)` API.

#### Detection Data Model

![TRR22BC53.SNOW.D Detection Data Model](ddms/trr22bc53_snow_d.png)

Unlike Procedure C, server-side `GlideRecord` reads bypass REST Table API
serialization: `gr.getValue('password')` returns raw 122-byte KMF ciphertext.
Under default Brazil KMF settings, attempting `gr.password.getDecryptedValue()`
from a Background Script is blocked by KMF Module Access Policy and emits a
high-signal `syslog` error (`level=2`,
`source=com.glide.ui.ServletErrorListener`, `Access Denied to cryptographic
module 'global.com_glide_web_service_consumer_glideencrypter'`, `KB1112530`),
while `new GlideEncrypter().decrypt(...)` throws a `java.lang.SecurityException`
(`KB1320986`). Additionally, every Background Script execution logs its
verbatim source code across three independent telemetry surfaces:
`syslog_transaction` (`type=other`, `url=/sys.scripts.do?...&script=...`),
`syslog` (`source=ScriptBackgroundCheck`), and `sys_script_execution_history`
(`executed_by`, `script`, `transaction`).

### Procedure E: REST Batch API Opaque-Envelope Secret Search (TRR22BC53.SNOW.E)

An adversary with valid REST credentials bound to the [REST Batch
API][snow-batch-api] (`now/batch`) wraps one or more Table API secret-search
sub-requests (`123TEXTQUERY321`, `LIKE`, `ENDSWITH`, or credential-table reads)
inside the JSON `rest_requests` array of `POST /api/now/v1/batch`. Even when
targeting non-denylisted tables, moving the query string into the JSON POST
body eliminates the target table name and search keywords from URL logging.
Inner sub-requests remain subject to their own API access policies and table
ACLs, while the Batch endpoint itself is governed by its `now/batch` REST API
Access Policy (`sys_api_access_policy`) and Inbound REST Rate Limit Rules
(`sys_rate_limit_rules`).

#### Detection Data Model

![TRR22BC53.SNOW.E Detection Data Model](ddms/trr22bc53_snow_e.png)

In lab validation, an `itil` user executed a batched
`short_descriptionLIKEpassword` query against `incident` (`HTTP 200`,
sub-request `200`). ServiceNow recorded only a single `syslog_transaction` row
with `type=batch_rest`, `url=/api/now/v1/batch?`, and `output_length=792`,
producing zero child transaction rows, zero `ts_query` rows, and zero
`sys_audit` rows. Even with `glide.rest.debug=true`, inner sub-request bodies
do not enter `syslog` or `syslog_transaction`.

### Procedure F: GraphQL API Opaque-Envelope Secret Search (TRR22BC53.SNOW.F)

An adversary with valid REST credentials bound to the [ServiceNow GraphQL
API][snow-graphql-api] (`now/graphql`) submits a `GlideRecord_Query` document
to `POST /api/now/graphql` carrying a secret-search predicate inside the
`queryConditions` argument (for example, `incident(queryConditions:
"short_descriptionLIKEpassword", pagination: { limit: 5, offset: 0 })`).
Like Procedure E, encapsulating the table name and search predicate inside a
POST JSON body conceals secret hunting even on non-denylisted tables, while
executing through the GraphQL schema resolver rather than the Batch HTTP
fan-out handler.

#### Detection Data Model

![TRR22BC53.SNOW.F Detection Data Model](ddms/trr22bc53_snow_f.png)

In lab validation, an `itil` user queried `incident` with
`queryConditions: "short_descriptionLIKEpassword"` (`HTTP 200`, 3 matching
records, zero GraphQL errors). ServiceNow recorded only a single
`syslog_transaction` row with `type=rest`, `url=/api/now/graphql?`, and
`output_length=322`, with zero `ts_query` rows, zero `sys_audit` rows, and
zero entries in `security_log_0.txt`. Enabling `glide.graphql.debug=true` wrote
the query structure to per-node `localhost_log` (`graphql_fields=
"GlideRecord_Query/incident"`, selected `_results` fields) while still
replacing the `queryConditions` string with `<scrubbed>`.

## Available Emulation Tests

All canonical procedures are paired with parameterized, bounded Atomic Red Team
tests in [`atomics/T1552/T1552.yaml`][art-t1552]:

| Procedure | Emulation Test(s) | Auth Mode |
| --- | --- | --- |
| `TRR22BC53.SNOW.A` | `TRR22BC53.SNOW.A — ServiceNow Global Zing Full-Text Secret Search` | Session cookie + `X-UserToken` |
| `TRR22BC53.SNOW.B` | `TRR22BC53.SNOW.B — ServiceNow Table API Zing Full-Text Secret Search (123TEXTQUERY321)`; `Substring Secret Search Across Unstructured Tables`; `Script and System Property Secret Search`; `Attachment Metadata Hunting for Secret Filenames`; `ECC Queue Payload Secret Search` | `x-sn-apikey` (Table API policy) |
| `TRR22BC53.SNOW.C` | `TRR22BC53.SNOW.C — ServiceNow Credential, OAuth, and Certificate Store Enumeration` | `x-sn-apikey` (Table API policy) |
| `TRR22BC53.SNOW.D` | `TRR22BC53.SNOW.D — ServiceNow Server-Side Password2 Decryption Validation (sys.scripts.do)` | Admin session (`manual`) |
| `TRR22BC53.SNOW.E` | `TRR22BC53.SNOW.E — ServiceNow REST Batch API Opaque-Envelope Secret Search` | `x-sn-apikey` (`now/batch` + `now/table`) |
| `TRR22BC53.SNOW.F` | `TRR22BC53.SNOW.F — ServiceNow GraphQL API Opaque-Envelope Secret Search` | `x-sn-apikey` (`now/graphql`) |

## References

- [MITRE ATT&CK T1552: Unsecured Credentials][T1552]
- [Trusted Service Infrastructure (TSI) — Thriving Defense][tsi-ref]
- [MDSec: Exploring ServiceNow for Red Team Operations][mdsec-snow]
- [ServiceNow Product Documentation: Zing Text Search][snow-zing]
- [ServiceNow Product Documentation: Table API][snow-table-api]
- [ServiceNow Product Documentation: Batch API][snow-batch-api]
- [ServiceNow Product Documentation: GraphQL API Framework][snow-graphql-api]
- [ServiceNow Product Documentation: Key Management Framework (KMF)][snow-kmf]

[T1552]: https://attack.mitre.org/techniques/T1552/
[tsi-ref]: https://thrivingdefense.com/reference/Trusted-Service-Infrastructure-(TSI)
[mdsec-snow]: https://www.mdsec.co.uk/2023/02/exploring-servicenow-for-red-team-operations/
[snow-zing]: https://docs.servicenow.com/bundle/xanadu-platform-administration/page/administer/search-administration/concept/c_ZingTextSearch.html
[snow-table-api]: https://docs.servicenow.com/bundle/xanadu-api-reference/page/integrate/inbound-rest/concept/c_TableAPI.html
[snow-batch-api]: https://docs.servicenow.com/bundle/xanadu-api-reference/page/integrate/inbound-rest/concept/batch-api.html
[snow-graphql-api]: https://docs.servicenow.com/bundle/xanadu-application-development/page/integrate/graphql/concept/graphql-framework.html
[snow-kmf]: https://docs.servicenow.com/bundle/xanadu-platform-security/page/administer/security/concept/key-management-framework.html
[art-t1552]: ../../../atomics/T1552/T1552.yaml
