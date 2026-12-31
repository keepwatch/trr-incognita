# Unsecured Credentials (ServiceNow)

## Metadata

| Key | Value |
| --- | --- |
| ID | TRR22BC53 |
| External IDs | [T1552] |
| Tactics | Credential Access |
| Platforms | ServiceNow |
| Contributors | Jordan Anderson (@keepwatch) |

### Scope Statement

This report covers searching for, enumerating, and extracting cleartext or
decryptable credentials, API keys, OAuth secrets, private keys, and sensitive
configuration secrets stored inside a ServiceNow instance through Global Zing
search, the REST Table API, native credential stores, server-side scripts, the
REST Batch API, and the GraphQL API. Initial compromise of ServiceNow sessions
or API keys, general bulk repository collection, and extracting credentials
from a MID Server host operating system are out of scope.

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

ServiceNow stores secrets across both unencrypted `string` columns and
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
  decrypted plaintext.
- **Server-side script KMF enforcement**: When an `admin` executes server-side
  JavaScript via `GlideRecord`, `gr.getValue('<field>')` returns raw KMF
  ciphertext rather than plaintext. Calling `gr.<field>.getDecryptedValue()`
  triggers a KMF Module Access Policy denial (`Access Denied to cryptographic
  module ... KB1112530`) unless explicitly authorized by a `security_admin`
  caller policy, and calling the deprecated `new GlideEncrypter().decrypt(...)`
  throws a `java.lang.SecurityException` (`KB1320986`).

### Access Control Boundaries (`itil` vs. `admin`)

Empirical REST Table API read and keyword-search queries
(`GET /api/now/table/<table>?sysparm_query=...`) across 18 secret-bearing
tables on stock ServiceNow Brazil confirm distinct Access Control List
(`sys_security_acl`) boundaries between a standard `itil` user and an `admin`:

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

### Detection Chokepoints and Structural Blind Spots

Platform-wide telemetry table schemas, `glide.parameter.dump.table_denylist`
anatomy, opt-in JVM debug flags (`glide.rest.debug`, `glide.graphql.debug`),
and SIEM ingestion guidance are maintained centrally in the
[ServiceNow platform reference][snow-platform],
[`DEFENSIVE_RECOMMENDATIONS.md`][snow-defensive], and
[`INGESTION.md`][snow-ingestion]. Four architectural behaviors define the main
chokepoints and blind spots for `T1552`:

- **Narrow search-audit chokepoint (`ts_query`)**: Only Global Zing Search
  (`/api/now/globalsearch/search`) writes to `ts_query`. Adversaries switching
  to Table API `123TEXTQUERY321`, `LIKE`/`ENDSWITH`, Batch, GraphQL, or
  server-side scripts bypass search-term auditing completely.
- **Silent REST decryption vs. noisy script decryption**: `admin` REST Table
  API reads transparently decrypt `Password2` fields with no KMF or `syslog`
  audit trail, whereas server-side `getDecryptedValue()` calls hit default KMF
  denial logging unless a `security_admin` caller policy permits them.
- **Silent `HTTP 403` status codes in `syslog_transaction`**: Blocked `itil`
  REST probes still record `http_response_code=200` in `syslog_transaction`,
  leaving **`output_length=0`** as the sole database-level failure indicator
  (compared to `output_length=13` for an empty `{"result":[]}` `HTTP 200`).
- **Opaque POST bodies and denylisted URL parameters**: Batch and GraphQL hide
  target tables and search parameters inside unlogged JSON bodies even for
  non-denylisted tables, while `glide.parameter.dump.table_denylist` (plus
  parent-to-child inheritance from `discovery_credentials` to
  `api_key_credentials`) strips all URL query parameters on 7 of the 18 tested
  tables by default:

| Parameter Visibility in `syslog_transaction.url` | Tested Tables |
| --- | --- |
| **Stripped (denylisted or inherited)** | `kb_knowledge`, `sys_journal_field`, `sys_email`, `sys_attachment`, `discovery_credentials`, `api_key_credentials` *(inherited)*, `sys_connection` |
| **Preserved verbatim (including on `HTTP 403` denials)** | `incident`, `sys_script_include`, `sys_script`, `sys_properties`, `sys_rest_message_fn`, `ecc_queue`, `ecc_agent_property`, `sys_auth_profile_basic`, `oauth_entity`, `oauth_credential`, `sys_certificate` |

Concrete hardening controls, selective denylist scrubbing guidance, and
detective Sigma rules addressing these blind spots are maintained in
[`DEFENSIVE_RECOMMENDATIONS.md`][snow-defensive].

## Procedures

| ID | Title | Tactic |
| --- | --- | --- |
| TRR22BC53.SNOW.A | Global Zing Full-Text Secret Search | Credential Access |
| TRR22BC53.SNOW.B | REST Table API Cleartext Secret Search | Credential Access |
| TRR22BC53.SNOW.C | REST Table API Credential Store Extraction | Credential Access |
| TRR22BC53.SNOW.D | Server-Side Script Secret Sweep and Explicit `Password2` Decryption | Credential Access |
| TRR22BC53.SNOW.E | REST Batch API Opaque-Envelope Secret Search | Credential Access |
| TRR22BC53.SNOW.F | GraphQL API Opaque-Envelope Secret Search | Credential Access |

### Procedure A: Global Zing Full-Text Secret Search (`TRR22BC53.SNOW.A`)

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

In lab validation, `/textsearch.do` and `/$sn_global_search_results.do` logged
`syslog_transaction` entries (`type=form`) with `sysparm_search=password`
preserved verbatim, and `/api/now/globalsearch/search` logged both a
`syslog_transaction` entry (`type=rest`,
`url=/api/now/globalsearch/search?sysparm_search=password`,
`output_length=28055`) and a matching **`ts_query`** record containing
`search_term="password"`, `user`, and `sys_created_by`. This is the only
tested procedure that populates `ts_query`.

#### Detection Data Model

![DDM for TRR22BC53.SNOW.A](ddms/trr22bc53_snow_a.png)

The DDM highlights dual visibility across `syslog_transaction` and `ts_query`
when Global Zing Search executes, while matched response snippets have no
native telemetry. Source JSON: [`trr22bc53_snow_a.json`][ddm-a].

### Procedure B: REST Table API Cleartext Secret Search (`TRR22BC53.SNOW.B`)

An adversary with a valid REST credential (`x-sn-apikey`, OAuth bearer token,
or session cookie) queries individual ServiceNow tables directly via
`GET /api/now/table/<table>?sysparm_query=<search_param>` using either the
internal Zing full-text operator (`123TEXTQUERY321=<keyword>`) or SQL substring
and suffix operators (`LIKE`, `ENDSWITH`). This procedure consolidates five
search patterns that share the exact same REST Table API handler and telemetry
pipeline:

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

Every invocation emits a `syslog_transaction` row with `type=rest`. On
denylisted tables (`kb_knowledge`, `sys_journal_field`, `sys_email`,
`sys_attachment`), ServiceNow strips all URL query parameters—including
`sysparm_query` search parameters and `sysparm_fields`—from
`syslog_transaction.url` by default. When a low-privilege (`itil`) caller
probes a restricted table and receives `HTTP 403`, `syslog_transaction` records
`http_response_code=200` with **`output_length=0`** while still preserving the
query parameters on non-denylisted tables.

To recover search-parameter visibility on high-value denylisted tables without
storing raw PII or secrets in SIEM logs, see the selective denylist and
pipeline scrubbing specification in
[`DEFENSIVE_RECOMMENDATIONS.md`][snow-defensive-denylist].

#### Detection Data Model

![DDM for TRR22BC53.SNOW.B](ddms/trr22bc53_snow_b.png)

The DDM isolates `syslog_transaction` (`type=rest`, including `output_length=0`
on silent `HTTP 403` denials) as the sole observable surface, while ACL
evaluation, search execution, and returned rows have no native telemetry.
Source JSON: [`trr22bc53_snow_b.json`][ddm-b].

### Procedure C: REST Table API Credential Store Extraction (`TRR22BC53.SNOW.C`)

An adversary with privileged REST access (`admin`, `credential_admin`, or
`oauth_admin`) queries ServiceNow's dedicated credential, OAuth, and
certificate stores over the [REST Table API][snow-table-api]:
`discovery_credentials`, `api_key_credentials`, `sys_auth_profile_basic`,
`oauth_entity`, `oauth_credential`, `sys_certificate`, and `sys_connection`.
Unlike Procedure B's cleartext string searches, reading these tables invokes an
additional essential platform operation: transparent server-side KMF decryption
of `Password2` fields during JSON response serialization.

Lab validation using temporary synthetic records in `sys_auth_profile_basic`,
`discovery_credentials`, and `oauth_entity` proved that `admin` REST Table API
reads return `Password2` values **in cleartext** in the JSON `value` field
(even when `sysparm_display_value=all` masks `display_value` as `**********`),
while `discovery_credentials.ssh_private_key`, `oauth_credential.token`, and
`sys_certificate.pem_certificate` are stored as unencrypted `string` columns.
Those unencrypted `string` columns remain inaccessible to standard `itil` users
on stock Brazil: `discovery_credentials` returns `HTTP 403`, while
`oauth_credential` and `sys_certificate` return `HTTP 200` with `0` rows due to
row-level ACLs. In `syslog_transaction` (`type=rest`), URL parameter visibility
follows the denylist split above (including inheritance from
`discovery_credentials` to `api_key_credentials`). Low-privilege (`itil`)
accounts can read `oauth_entity` metadata (`sys_id`, `name`) but receive
`HTTP 403` when requesting `client_secret` or restricted credential tables
(`output_length=0` in `syslog_transaction`).

To prevent privileged API keys from reading sensitive credential tables over
REST, bind them to table-scoped REST API Access Policies
(`apply_all_tables=false`) that explicitly exclude credential stores—see
[`DEFENSIVE_RECOMMENDATIONS.md`][snow-defensive-attack-surface].

#### Detection Data Model

![DDM for TRR22BC53.SNOW.C](ddms/trr22bc53_snow_c.png)

The DDM shows `syslog_transaction` on the inbound credential-store query while
transparent `Password2` decryption during JSON serialization and returned
cleartext values produce no native telemetry. Source JSON:
[`trr22bc53_snow_c.json`][ddm-c].

### Procedure D: Server-Side Script Secret Sweep and Explicit `Password2` Decryption (`TRR22BC53.SNOW.D`)

A privileged adversary executes server-side Glide JavaScript calling
`GlideRecord` (which bypasses table and field ACLs) to sweep secret-bearing
tables or attempt explicit decryption of `Password2` fields via
`gr.<field>.getDecryptedValue()` or the legacy
`new GlideEncrypter().decrypt(...)` API. Because ServiceNow supports many
distinct server-side script execution paths—including Background Scripts
(`/sys.scripts.do`), Fix Scripts, Scheduled Scripts, Business Rules, and Script
Includes—those execution vectors are documented in
[`TRR6AEB22`][trr-script-exec] rather than duplicated here.

What is unique to `T1552` is how server-side `GlideRecord` interacts with
`Password2` encryption compared to Procedure C:

- `gr.getValue('<field>')` bypasses REST Table API serialization and returns
  raw 122-byte KMF ciphertext rather than plaintext.
- Under default Brazil KMF settings, calling `gr.password.getDecryptedValue()`
  is blocked by KMF Module Access Policy and emits a high-signal `syslog` error
  (`level=2`, `source=com.glide.ui.ServletErrorListener`, `Access Denied to
  cryptographic module 'global.com_glide_web_service_consumer_glideencrypter'`,
  `KB1112530`), while `new GlideEncrypter().decrypt(...)` throws a
  `java.lang.SecurityException` (`KB1320986`). If a `security_admin` has
  approved a `sys_kmf_crypto_caller_policy` record allowing the script scope to
  access that cryptographic module, `getDecryptedValue()` succeeds without
  emitting the `level=2` KMF denial error, leaving only upstream
  script-execution telemetry `[?]`.
- When invoked via `/sys.scripts.do` (as validated in lab testing), the
  verbatim script source is additionally recorded across `syslog_transaction`
  (`type=other`), `syslog` (`source=ScriptBackgroundCheck`), and
  `sys_script_execution_history`.

To limit privileged script-based secret sweeps, enforce break-glass `admin`
elevation and avoid broad `sys_kmf_crypto_caller_policy` exemptions—see
[`DEFENSIVE_RECOMMENDATIONS.md`][snow-defensive-attack-surface].

#### Detection Data Model

![DDM for TRR22BC53.SNOW.D](ddms/trr22bc53_snow_d.png)

The DDM delegates the server-side script execution trigger to
[`TRR6AEB22`][trr-script-exec], marks the `GlideRecord` table sweep as having
no native read telemetry, and highlights `syslog` (`ServletErrorListener`,
`level=2`) when explicit `Password2` decryption hits default KMF policy.
Source JSON: [`trr22bc53_snow_d.json`][ddm-d].

### Procedure E: REST Batch API Opaque-Envelope Secret Search (`TRR22BC53.SNOW.E`)

An adversary with valid REST credentials bound to the [REST Batch
API][snow-batch-api] (`now/batch`) wraps one or more Table API secret-search
sub-requests (`123TEXTQUERY321`, `LIKE`, `ENDSWITH`, or credential-table reads)
inside the JSON `rest_requests` array of `POST /api/now/v1/batch`. Moving the
query string into the JSON POST body removes both the target table name and
search keywords from URL logging even on non-denylisted tables.

In lab validation, an `itil` user executed a batched
`short_descriptionLIKEpassword` query against `incident` (`HTTP 200`,
sub-request `200`). ServiceNow recorded a single `syslog_transaction` row with
`type=batch_rest`, `url=/api/now/v1/batch?`, and `output_length=792`, concealing
the inner target table and search parameters.

To restrict Batch API usage, apply a locked-down `sys_api_access_policy` on
`api_path=now/batch` with `enforce_for_interactive_session=true` and tight rate
limits—see [`DEFENSIVE_RECOMMENDATIONS.md`][snow-defensive-batch].

#### Detection Data Model

![DDM for TRR22BC53.SNOW.E](ddms/trr22bc53_snow_e.png)

The DDM records `syslog_transaction` (`type=batch_rest`,
`url=/api/now/v1/batch?`) on the outer envelope, while internal sub-request
fan-out and aggregated results have no native telemetry. Source JSON:
[`trr22bc53_snow_e.json`][ddm-e].

### Procedure F: GraphQL API Opaque-Envelope Secret Search (`TRR22BC53.SNOW.F`)

An adversary with valid REST credentials bound to the [ServiceNow GraphQL
API][snow-graphql-api] (`now/graphql`) submits a `GlideRecord_Query` document
to `POST /api/now/graphql` carrying a search parameter inside the
`queryConditions` argument (for example, `incident(queryConditions:
"short_descriptionLIKEpassword", pagination: { limit: 5, offset: 0 })`).
Encapsulating the table name and search parameter inside a POST JSON body
conceals secret hunting even on non-denylisted tables while executing through
the GraphQL schema resolver rather than the Batch HTTP fan-out handler.

In lab validation, an `itil` user queried `incident` with
`queryConditions: "short_descriptionLIKEpassword"` (`HTTP 200`, 3 matching
records). ServiceNow recorded a single `syslog_transaction` row (`type=rest`,
`url=/api/now/graphql?`, `output_length=322`). Zero GraphQL query log tables
exist in the database; enabling `glide.graphql.debug=true` logs the query name,
resolver table (`graphql_fields="GlideRecord_Query/incident"`), and selected
columns to per-node JVM `localhost_log` only, while still replacing
`queryConditions` with `<scrubbed>`.

To restrict GraphQL exposure or capture full `queryConditions` predicates via
an external gateway, see
[`DEFENSIVE_RECOMMENDATIONS.md`][snow-defensive-graphql].

#### Detection Data Model

![DDM for TRR22BC53.SNOW.F](ddms/trr22bc53_snow_f.png)

The DDM shows `syslog_transaction` (`type=rest`, `url=/api/now/graphql?`) on
the outer POST request, while `GlideRecord_Query` resolution and returned JSON
fields produce no native database telemetry. Source JSON:
[`trr22bc53_snow_f.json`][ddm-f].

### Telemetry Coverage Summary

The table below summarizes which native ServiceNow telemetry surfaces emit
records for each procedure under default Brazil logging settings (`Yes` =
recorded, `Conditional` = depends on config/inputs, `Opt-in` = requires debug
property and node log streaming, `No` = no entries observed):

| Procedure | `syslog_transaction` | `ts_query` | `syslog` | `sys_script_execution_history` | `sys_audit` | `sysevent` | Node `localhost_log` |
| --- | --- | --- | --- | --- | --- | --- | --- |
| A: Global Zing Search | Yes (`type=form` / `rest`; `sysparm_search` kept) | Yes (`search_term`, `user`) | No | No | No | No | Yes (transaction) |
| B: REST Table API Search | Yes (`type=rest`; params stripped if denylisted; `output_length=0` on `403`) | No | No | No | No | No | Yes (transaction) |
| C: REST Credential Store Extraction | Yes (`type=rest`; inherited denylist on `api_key_credentials`; `output_length=0` on `403`) | No | No | No | No | No | Yes (transaction) |
| D: Server-Side Script & `Password2` | Conditional (`/sys.scripts.do` only; logs script execution, not `GlideRecord` reads; see `TRR6AEB22`) | No | Conditional (`level=2` KMF denial only when no KMF caller policy allows it; `ScriptBackgroundCheck` on `/sys.scripts.do` only) | Conditional (`/sys.scripts.do`) | No (reads) | No | Yes (KMF / script) |
| E: REST Batch API Search | Yes (`type=batch_rest`; outer POST only — nested tables and search parameters omitted) | No | No | No | No | No | Yes (outer POST only) |
| F: GraphQL API Search | Yes (`type=rest`; outer POST only — GraphQL table names and `queryConditions` omitted) | No | No | No | No | No | Opt-in (`glide.graphql.debug=true`; `queryConditions` `<scrubbed>`) |

## Available Emulation Tests

| ID | Link |
| --- | --- |
| TRR22BC53.SNOW.A | [ART T1552][art-t1552] |
| TRR22BC53.SNOW.B | [ART T1552][art-t1552] |
| TRR22BC53.SNOW.C | [ART T1552][art-t1552] |
| TRR22BC53.SNOW.D | [ART T1552][art-t1552] |
| TRR22BC53.SNOW.E | [ART T1552][art-t1552] |
| TRR22BC53.SNOW.F | [ART T1552][art-t1552] |

## References

- [MITRE ATT&CK T1552: Unsecured Credentials][T1552]
- [Thriving Defense: Trusted Service Infrastructure (TSI)][tsi-ref]
- [MDSec: When it Snows it Pours - Anatomy of a ServiceNow Red Team][mdsec-snow]
- [ServiceNow Product Documentation: Zing Text Search][snow-zing]
- [ServiceNow Product Documentation: Table API][snow-table-api]
- [ServiceNow Product Documentation: Batch API][snow-batch-api]
- [ServiceNow Product Documentation: GraphQL API Framework][snow-graphql-api]
- [ServiceNow Product Documentation: Key Management Framework (KMF)][snow-kmf]

[T1552]: https://attack.mitre.org/techniques/T1552/
[tsi-ref]: https://thrivingdefense.com/reference/Trusted-Service-Infrastructure-(TSI)
[mdsec-snow]: https://www.mdsec.co.uk/2023/12/when-it-snows-it-pours-anatomy-of-a-servicenow-red-team/
[snow-zing]: https://docs.servicenow.com/bundle/xanadu-platform-administration/page/administer/search-administration/concept/c_ZingTextSearch.html
[snow-table-api]: https://docs.servicenow.com/bundle/xanadu-api-reference/page/integrate/inbound-rest/concept/c_TableAPI.html
[snow-batch-api]: https://docs.servicenow.com/bundle/xanadu-api-reference/page/integrate/inbound-rest/concept/batch-api.html
[snow-graphql-api]: https://docs.servicenow.com/bundle/xanadu-application-development/page/integrate/graphql/concept/graphql-framework.html
[snow-kmf]: https://docs.servicenow.com/bundle/xanadu-platform-security/page/administer/security/concept/key-management-framework.html
[art-t1552]: ../../../atomics/T1552/T1552.yaml
[snow-platform]: ../../../docs/platforms/servicenow.md
[snow-defensive]: ../../../controls/servicenow/DEFENSIVE_RECOMMENDATIONS.md
[snow-defensive-attack-surface]: ../../../controls/servicenow/DEFENSIVE_RECOMMENDATIONS.md#1-attack-surface-reduction-disable-or-restrict-high-risk-interfaces
[snow-defensive-batch]: ../../../controls/servicenow/DEFENSIVE_RECOMMENDATIONS.md#1a-disabling-or-restricting-the-rest-batch-api-apinowv1batch
[snow-defensive-denylist]: ../../../controls/servicenow/DEFENSIVE_RECOMMENDATIONS.md#2-closing-glideparameterdumptable_denylist-blind-spots-safely
[snow-defensive-graphql]: ../../../controls/servicenow/DEFENSIVE_RECOMMENDATIONS.md#d-closing-the-graphql-logging-gap-telemetry-enablement-guidance
[snow-ingestion]: ../../../controls/servicenow/INGESTION.md
[trr-script-exec]: ../../trr6aeb22/snow/README.md
[ddm-a]: ddms/trr22bc53_snow_a.json
[ddm-b]: ddms/trr22bc53_snow_b.json
[ddm-c]: ddms/trr22bc53_snow_c.json
[ddm-d]: ddms/trr22bc53_snow_d.json
[ddm-e]: ddms/trr22bc53_snow_e.json
[ddm-f]: ddms/trr22bc53_snow_f.json
