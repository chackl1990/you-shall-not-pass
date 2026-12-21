# NGINX monitoring

**Overview → Live traffic** is available after sign-in. The panel refreshes every two seconds while the overview is visible. The 60-second chart builds up in the browser. The independent hourly history below it updates every minute. Neither view needs a running Prometheus server.

## What the numbers mean

| Signal | Source and scope |
| --- | --- |
| Requests/s and outbound bytes/s | Logged responses and response body bytes divided by 10 over the last ten complete seconds. The first interval after startup can be partial. |
| Average duration | Mean NGINX request time for completed requests with valid timing. Includes time receiving the request and sending the response. A dash means no measurements. |
| 4xx and 5xx | Counts over the same ten seconds. These include access rejections and missing paths. |
| Active, reading, writing, waiting | Server-wide [NGINX status](https://nginx.org/en/docs/http/ngx_http_stub_status_module.html) from the private status socket. Shown only for administrators. Idle keep-alive connections count as active. |
| Engine and log health | A missing or stale measurement is displayed separately from zero traffic. The browser retries automatically. Dashboard access ends on session loss. |

Managers see HTTP data only for currently assigned hosts and stream authorization pages. The live endpoint checks assignments on each request. The traffic figures omit management requests, default virtual hosts, raw TCP/UDP relay bytes and services with access logging disabled. The NGINX process counters include all listeners, including internal probes and management activity. A quiet server can therefore still report active connections.

## Enable the Prometheus endpoint

The optional endpoint is **HTTPS GET /metrics on the management listener**, normally port 81. No additional port is opened. Existing network policy still applies. The dedicated bearer secret grants only aggregate read access. An application login, administrator session or management API token cannot replace it. The endpoint returns HTTP 403 until a valid secret is mounted. The dashboard continues to work independently.

1. Choose a private management address reachable by Prometheus. The default published port is loopback-only. For containers, prefer an isolated management network and a DNS name matching the management certificate. Keep public ingress closed. Use a trusted certificate or configure the private signing CA for Prometheus.
2. Create a random secret **outside the checkout and data volume**. In a private directory on the Docker host, use a fresh filename and limit read permission to the required service identities. On Linux the following example assumes the gateway's default UID. Give Prometheus a separate, equally protected copy or a secret mount readable by its service identity.

```sh
umask 077
openssl rand -hex 32 > metrics_token
export YSNP_METRICS_TOKEN_PATH="$PWD/metrics_token"
sudo chown 10001:10001 "$YSNP_METRICS_TOKEN_PATH"
```

3. From the project directory include the optional Compose override. Preserve your existing project name and any other overrides. Keep the host path in your deployment configuration for future recreation.

```sh
docker compose -f compose.yaml -f compose.monitoring.yaml up -d --build
```

4. Under **Overview → Prometheus**, check for **Token configured**. The gateway reads a regular file at `/run/secrets/metrics_token` on each authorized attempt. An alternate absolute in-container path can be set with `YSNP_METRICS_TOKEN_FILE`. The token accepts 32–128 ASCII letters, digits, hyphens or underscores with an optional trailing newline. File symlinks are rejected. Avoid URLs, command-line tokens, access logs and source control.
5. Mount the matching token at the path accessible from Prometheus. Add this job to your existing [scrape configuration](https://prometheus.io/docs/prometheus/latest/configuration/configuration/), replacing the sample name. Omit the `tls_config` block if the server chain is already trusted. Do not disable certificate verification.

```yaml
scrape_configs:
  - job_name: youshallnotpass
    scheme: https
    metrics_path: /metrics
    scrape_interval: 15s
    scrape_timeout: 5s
    authorization:
      type: Bearer
      credentials_file: /run/secrets/metrics_token
    tls_config:
      ca_file: /etc/prometheus/certs/management-ca.pem
    static_configs:
      - targets: ["proxy.example.test:81"]
```

6. Validate with `promtool check config /etc/prometheus/prometheus.yml` and reload Prometheus. The target should report `up == 1`, `nginx_up == 1` and `youshallnotpass_access_log_up == 1`. A missing target or failed HTTPS scrape is a different failure from a successfully scraped unhealthy probe. Rotate both files together. Recreate any container whose bind mount still points to an old inode after atomic replacement. Removing the mounted secret disables scrapes.

## Exported metrics

The endpoint returns [Prometheus text format 0.0.4](https://prometheus.io/docs/instrumenting/exposition_formats/) with HELP and TYPE records. There are no resource, user, IP, path or domain labels. Use Prometheus target labels for instance and environment.

| Series | Type | Meaning |
| --- | --- | --- |
| `nginx_up` | Gauge | Latest private status read succeeded and is fresh |
| `nginx_connections_active`, `nginx_connections_reading`, `nginx_connections_writing`, `nginx_connections_waiting` | Gauges | Current connection counts by state |
| `nginx_connections_accepted_total`, `nginx_connections_handled_total` | Counters | Accepted and handled connections |
| `nginx_http_requests_total` | Counter | Requests across all NGINX listeners |
| `youshallnotpass_last_sample_timestamp_seconds` | Gauge | Unix time of the latest probe attempt |
| `youshallnotpass_access_log_up` | Gauge | Log available and collector caught up |
| `youshallnotpass_http_requests_total` | Counter | Logged service requests |
| `youshallnotpass_http_response_bytes_total` | Counter | Logged service response body bytes |
| `youshallnotpass_http_client_errors_total`, `youshallnotpass_http_server_errors_total` | Counters | 4xx and 5xx service responses |
| `youshallnotpass_http_request_duration_seconds_total`, `youshallnotpass_http_timed_requests_total` | Counters | Sum and sample count of measured service durations |

Use `rate(youshallnotpass_http_requests_total[5m])` for traffic and `increase(youshallnotpass_http_server_errors_total[5m])` for errors. For mean request time in milliseconds use the following query, which omits periods without timed requests.

```promql
1000 * rate(youshallnotpass_http_request_duration_seconds_total[5m])
/ (rate(youshallnotpass_http_timed_requests_total[5m]) > 0)
```

For availability alerts, monitor `up{job="youshallnotpass"} == 0` as well as both health gauges. When NGINX itself stops, the HTTPS endpoint also becomes unreachable.

The single background sampler runs once a second. Exported service counters start at process startup and reset on restart. The collector skips old records, keeps up to two retired log descriptors for ten seconds across rotation and limits work per descriptor to 1 MiB or 8,192 lines per tick. The live window holds at most 4,096 service IDs per second. During a backlog, stale input or overflow the health gauge falls to zero and affected series are omitted. Sustained overload or rapid repeated rotations can lose live samples. The separate historical log processor keeps its own persistent offsets.
