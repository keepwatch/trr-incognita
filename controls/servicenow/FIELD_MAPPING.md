# ServiceNow Sigma Field Mapping

SigmaHQ does not yet maintain an official ServiceNow logsource taxonomy or processing pipeline. The rules under [`controls/sigma/`](../sigma/) therefore use ServiceNow's **native table and column names** (empirically verified on ServiceNow Brazil) so they remain directly readable and straightforward to map to any SIEM via a small pySigma processing pipeline.

## Logsource Convention

Every rule uses `product: servicenow` with `service` set to the exact ServiceNow source table:

| Sigma `logsource` | ServiceNow Source Table |
| --- | --- |
| `product: servicenow`, `service: syslog_transaction` | `syslog_transaction` |
| `product: servicenow`, `service: ts_query` | `ts_query` |
| `product: servicenow`, `service: sysevent` | `sysevent` |
| `product: servicenow`, `service: syslog` | `syslog` |
| `product: servicenow`, `service: sys_audit` | `sys_audit` |
| `product: servicenow`, `service: sys_script_execution_history` | `sys_script_execution_history` |
| `product: servicenow`, `service: sys_update_xml` | `sys_update_xml` |
| `product: servicenow`, `service: sys_progress_worker` | `sys_progress_worker` |
| `product: servicenow`, `service: sys_flow_context` | `sys_flow_context` |
| `product: servicenow`, `service: sys_import_set` | `sys_import_set` |
| `product: servicenow`, `service: sys_gs_incompatible_scripts` | `sys_gs_incompatible_scripts` |
| `product: servicenow`, `service: security_log` | Per-node `security_log_0.txt` (`SECLOG`, via LES) |

## Native Field Schema & SIEM Crosswalk

### `syslog_transaction`

| Sigma Field (Native) | Example Observed Value | Meaning | Typical SIEM Mapping (Splunk / Sentinel / ECS) |
| --- | --- | --- | --- |
| `type` | `rest`, `batch_rest`, `json`, `export`, `soap`, `form`, `other` | ServiceNow transaction processor type | `type` / `TransactionType_s` / `event.action` |
| `url` | `/api/now/table/sys_attachment_doc` | Relative request URI (params stripped on denylisted tables) | `url` / `Url_s` / `url.original` |
| `sys_created_by` | `t1213_user`, `guest` | Authenticated username (or `guest` if unauthenticated) | `sys_created_by` / `CreatedBy_s` / `user.name` |
| `remote_ip` | `203.0.113.10` | Client source IP address | `remote_ip` / `RemoteIp_s` / `source.ip` |
| `output_length` | `106879`, `0` | Response size in bytes *(string in JSON API; `0` identifies Table API `HTTP 403` ACL denials)* | `output_length` / `OutputLength_d` / `http.response.bytes` |
| `http_response_code` | `200` | Logged servlet response code *(caveat: empirically still records `200` even on Table API `HTTP 403` ACL rejections)* | `http_response_code` / `HttpStatus_d` / `http.response.status_code` |
| `session` | `65FF984B...` | ServiceNow session identifier | `session` / `Session_s` / `event.id` |
| `response_time` | `564` | Total transaction latency (ms) | `response_time` / `ResponseTime_d` / `event.duration` |

### `ts_query`

| Sigma Field (Native) | Example Observed Value | Meaning | Typical SIEM Mapping |
| --- | --- | --- | --- |
| `search_term` | `password` | Keyword submitted to `/api/now/globalsearch/search` | `search_term` / `SearchTerm_s` / `url.query` |
| `user` | `95114126...` | Executing `sys_user` reference `sys_id` | `user` / `User_s` / `user.id` |
| `sys_created_by` | `t1213_admin` | Acting username | `sys_created_by` / `CreatedBy_s` / `user.name` |

### `sysevent`

| Sigma Field (Native) | Example Observed Value | Meaning | Typical SIEM Mapping |
| --- | --- | --- | --- |
| `name` | `attachment.read` | Platform event name | `name` / `EventName_s` / `event.action` |
| `table` | `sys_attachment` | Source table associated with the event | `table` / `Table_s` / `service.type` |
| `instance` | `003a3ef24ff1120031577d2ca310c74b` | Target record `sys_id` | `instance` / `Instance_s` / `file.inode` |
| `parm1` | `sample_attachment.png` | Attachment filename (for `attachment.read`) | `parm1` / `Parm1_s` / `file.name` |
| `parm2` | `sys_product_help` | Parent table name (for `attachment.read`) | `parm2` / `Parm2_s` / `labels.parent_table` |
| `user_name` | `t1213_user` | Acting username | `user_name` / `UserName_s` / `user.name` |

### `syslog` & `sys_script_execution_history`

| Sigma Field (Native) | Table | Example Observed Value | Meaning |
| --- | --- | --- | --- |
| `source` | `syslog` | `ScriptBackgroundCheck`, `SOAPProcessor`, `com.glide.ui.ServletErrorListener` | Subsystem emitting the log entry |
| `level` | `syslog` | `0` (Info), `2` (Error — e.g., KMF `Access Denied` on `Password2` decryption) | Severity level in syslog |
| `message` | `syslog` | `Background Script run by: ... var gr = new GlideRecord(...)` | Full log text (contains verbatim script, KMF denial error, or opt-in SOAP XML) |
| `sys_created_by` | `syslog` | `t1213_admin` | Acting username |
| `script` | `sys_script_execution_history` | `var gr = new GlideRecord('kb_knowledge');...` | Verbatim executed background script |
| `result` | `sys_script_execution_history` | `*** Script: ...` | Script execution output |
| `executed_by` | `sys_script_execution_history` | `95114126...` | Executing user `sys_id` |

### `sys_audit`

| Sigma Field (Native) | Example Observed Value | Meaning |
| --- | --- | --- |
| `tablename` | `sys_report` | Audited table modified |
| `fieldname` | `name`, `DELETED` | Field updated or deletion marker |
| `newvalue` | `ATOMIC_T1213_P10_TEST_REPORT` | New field value |
| `user` | `t1213_admin` | Acting username |

### `sys_update_xml`

| Sigma Field (Native) | Example Observed Value | Meaning |
| --- | --- | --- |
| `action` | `INSERT_OR_UPDATE`, `DELETE` | Metadata change operation |
| `type` | `Business Rule`, `Script Include`, `Fix Script`, `Widget`, `Action Type`, `Script Action`, `Table Transform Map`, `User Criteria`, `Record Producer` | Human-readable metadata record type |
| `name` | `sys_script_<sys_id>` | Target table and record `sys_id` |
| `payload` | `<record_update>...<script><![CDATA[...]]></script>...</record_update>` | Serialized XML snapshot containing verbatim script source |
| `sys_created_by` | `t1213_admin` | Acting username |

### `sys_progress_worker`

| Sigma Field (Native) | Example Observed Value | Meaning |
| --- | --- | --- |
| `name` | `Fix Script: ATOMIC_T1059_007_P2_FIX` | Worker display name (`Fix Script: <name>` for Procedure B) |
| `state` | `complete` | Worker lifecycle state |
| `state_code` | `success` | Execution result code |
| `message` | `*** Script: ...` | Captured script output |
| `sys_created_by` | `t1213_admin` | Acting username |

### `sys_flow_context`, `sys_import_set`, & `sys_gs_incompatible_scripts`

| Sigma Field (Native) | Table | Example Observed Value | Meaning |
| --- | --- | --- | --- |
| `name` | `sys_flow_context` | `ATOMIC_T1059_007_P9_ACTION` | Executed Flow or Workflow Studio Action name |
| `state` | `sys_flow_context` | `COMPLETE` | Flow Engine execution state |
| `table_name` | `sys_import_set` | `imp_notification` | Target Import Set staging table |
| `mode` | `sys_import_set` | `synchronous` | Import execution mode |
| `scope` | `sys_gs_incompatible_scripts` | `rhino.sandbox` | Guarded Script Evaluator sandbox scope |
| `pagetitle` | `sys_gs_incompatible_scripts` | `api/now/table/incident` | Target endpoint/table where expression was rejected |
| `normalized_script` | `sys_gs_incompatible_scripts` | `var x=?;x;` | Normalized rejected JavaScript expression |
| `sys_created_by` | *(all three)* | `t1213_user` | Acting username |

### `security_log` (`security_log_0.txt` / `SECLOG`)

| Sigma Field (Native) | Example Observed Value | Meaning |
| --- | --- | --- |
| `event` | `BACKGROUND_SCRIPT_EXECUTION`, `GLIDE_RECORD_ACCESS`, `PPROCESS_ACCESS_DENIED` | ServiceNow security event type |
| `table` | `sys_ws_definition`, `sysevent_script_action` | Watched table modified (`GLIDE_RECORD_ACCESS`) |
| `db_operation` | `insert`, `update`, `delete` | Database operation performed on watched table |
| `watched_field_values` | `base_uri EQ /api/...` | Watched key fields captured by `SECLOG` |
| `user` | `t1213_admin` | Acting username |

## Minimal pySigma Field-Rename Pipeline Example

To compile these rules for Splunk, KQL (Sentinel), or Lucene/ES|QL, map `product: servicenow` + `service: <table>` to your target index/table and rename only the fields your ingestion connector alters:

```yaml
name: ServiceNow Native to Custom SIEM Pipeline
priority: 20
transformations:
  - id: snow_logsource_table
    type: set_state
    key: table
    val: syslog_transaction
    rule_conditions:
      - type: logsource
        product: servicenow
        service: syslog_transaction
```
