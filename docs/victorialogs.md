# VictoriaLogs

[Handbook](README.md) · [Monitoring](monitoring.md) · [Log views](console.md#text-logs)

An administrator can open **Settings → VictoriaLogs** to connect an existing [VictoriaLogs](https://docs.victoriametrics.com/victorialogs/) deployment. The integration starts disabled. Existing installations keep their local log settings. No additional YSNP container or log forwarder is required.

## Connect a server

1. Turn on **Enable VictoriaLogs**. Give each installation a unique, stable **Instance** using 1–128 ASCII letters, digits, dots, underscores or hyphens. Queries always select this value. Applications that share a VictoriaLogs account must use distinct instance names.
2. Enter base URLs reachable from the YSNP container. A path prefix for a reverse proxy is allowed. Omit API paths, credentials, query strings and fragments.
3. Choose **None**, **Basic Auth** or **Bearer token**. Use HTTPS with **Verify TLS certificate** enabled. Provide a PEM CA bundle for a private trust root. A custom bundle replaces the default trust roots for these connections. Both URLs use the same credentials, trust settings and optional numeric **AccountID** and **ProjectID** headers. Only use trusted endpoints. HTTP exposes log contents and credentials in transit.
4. Save changes and select **Test connection**. It uses the saved settings for the selected directions. It sends an empty compressed batch for writes and a limited query for reads. For an end-to-end check, generate a permitted request and find the event in **Logs** after the next flush.
5. Check the sender state and counters under **Operations → Monitoring**. Verify delivery before switching off local storage.

| Deployment | Write URL / single-node URL | Read URL |
| --- | --- | --- |
| Single node | `https://logs.example.org` | Leave empty |
| Cluster | `https://vlinsert.example.org` | `https://vlselect.example.org` |

YSNP appends `/insert/jsonline` and `/select/logsql/query` respectively. The password or token is encrypted using the installation key. Leave it empty to keep it. Re-enter it when changing destinations, tenant headers, username, authentication or TLS settings. Selecting **None** clears it. Protect backups and restrict access to VictoriaLogs itself. An instance label is a query filter. Separate credentials and server-side authorization protect data across deployments.

## Choose where logs go

| Setting | Default | Effect |
| --- | --- | --- |
| Enable VictoriaLogs | Off | Enables the selected remote operations. |
| Send logs to VictoriaLogs | On | Forwards new events in the selected categories while the integration is enabled. No historical import. |
| Read logs from VictoriaLogs | Off | Uses VictoriaLogs for detailed **Logs** views while the integration is enabled. Empty results stay empty. A failed query shows an error and never loads local logs. |
| Store detailed logs locally | On | Independently controls local detail storage. Off stops new daily archive lines, recent access records in RAM and local sign-in, change and certificate event records. Previously saved records remain subject to their existing retention policies. |

For remote-only operation, enable sending and reading, then turn off local storage. With both storage and sending off, new detail events are discarded. Hourly traffic and error totals, country statistics, filter hit counters, failed-attempt counters and locks stay local. Security enforcement continues during outages. Operational state such as configuration revisions, certificate status and container diagnostics remains available. Custom Angie log directives are outside these controls.

The category switches filter outgoing events. Monitoring and per-service **Persist access logs** settings still control collection. The same URL policies and redaction rules apply to both destinations. Disabling a category does not remove historical records in VictoriaLogs. Manage remote retention and deletion there.

Managers retain their assigned scopes. In remote read mode the overview and certificate pages link to **Logs** for details. The local compatibility endpoints for log tails and audit records return HTTP 503 in this mode. YSNP keeps hourly aggregates locally without a separate log tab.

## Management activity

Console HTTP requests use `log_type="access"`, `host="management"` and `scope="admin"`. The **Access Allowed** and **Access Blocked** switches control delivery by decision. The **Management** switch covers internal Rust service notices with `log_type="management"`. The console includes older HTTP events stored under Management in the administrator's Access view without rewriting them.

YSNP enforces administrator access on remote queries and returned records. For direct VictoriaLogs access, configure permissions on the server or its authentication proxy as well.

## Query fields

The stream fields are `instance`, `log_type` and either `host` or `stream`. Management uses `host="management"`. For an unassigned request `host` is `unassigned`. Look at `requested_host` or `sni` when available. `scope`, `host_id` and `stream_id` identify resources. The UTC log line is in `_msg`.

Use `code` and `request` as ordinary searchable fields. Keeping request paths out of the stream identity avoids creating a stream per URL. `request` contains the method and the sanitized URL when recorded. Other fields depend on the event, including `decision`, `client_ip`, `country`, `protocol`, `bytes`, `reason`, `filter` and `event_id`. An upstream 403 can have `decision="allow"` because the gateway allowed it through.

LogsQL examples for instance `edge-01` follow.

```text
instance:="edge-01" AND log_type:="access" AND scope:="admin"
instance:="edge-01" AND log_type:="management" AND NOT scope:="admin"
instance:="edge-01" AND log_type:="access" AND decision:="blocked"
instance:="edge-01" AND host:="files.example.org" AND code:="200"
instance:="edge-01" AND stream:="database"
instance:="edge-01" AND host:="unassigned" AND log_type:="default"
```

## Delivery and limits

The log worker batches events in memory. A separate sender compresses JSON lines with gzip. Its queue holds up to 256 batches or 4 MiB of uncompressed payload. On overload it evicts the oldest queued batches. A batch gets up to three attempts with short delays. Delivery is best effort. Outages, overload, restarts or destination changes can lose pending events. Retries can duplicate a batch if a reply was lost. Use `event_id` to identify duplicates. No disk spool is created. The sender counters reset when the log worker restarts.

Remote views fetch up to 500 events per window and apply the existing scope and search checks. The reply limit is 8 MiB. Keep server time synchronized. The optional Rust integration test uses a disposable single node on loopback port 19428 and cluster frontends on ports 19429 and 19430 pointing to that node. With these running, use `cargo test --locked --lib single_node_and_cluster_round_trip -- --ignored` from `rust/`.
