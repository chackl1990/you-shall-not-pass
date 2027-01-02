---
aliases:
  - "Management console"
tags:
  - ysnp/setup
---

# Management console

[Handbook](README.md) · [Architecture and data boundaries](architecture.md) · [Moving to Angie OSS](angie.md)

## Overview

The live **Angie · HTTP traffic** panel shows the current sample. Below it, **Angie · HTTP history without Management Console** lets you switch between **24 hours** and **7 days**. The [three host charts](monitoring.md#http-history-by-host) separate request counts, sent bytes and received bytes. Each host keeps its color across all three charts. Select a bar segment for its values or focus the bar to read the interval breakdown.

## Forms and selections

Record tables and checkbox lists open in alphabetical order, with numbers sorted naturally (Host 2 before Host 10). Select a column heading to sort, then select it again to reverse the order. The arrow shows the current direction. Sorting leaves filters and assignments intact. On the dashboard, Unassigned stays at the top and live updates keep the selected order. Sign-ins open newest first and sort within the current page. Text logs keep their original order.

Record tables show the local ID in the first column. Use the host ID to match Grafana series. Migration tables label source identifiers separately from local IDs. After you save or delete a record, the console returns to the same part of the list.

The record editor stays 3% of the viewport height from the top as you switch tabs. The main area is at most 1,000 pixels wide. Select a record row to open a 660-pixel editor with one setting per row. The editor fits smaller screens. Close it with Escape or the close button. Links and action buttons inside a row retain their own actions. Under **Hosts → General → Domains / Sources**, use **Add domain** and **Remove** to maintain the list. Use the label or the switch to change a setting. Save the form to apply changes unless the control explicitly saves immediately, such as **Certificates → Let's Encrypt requests**.

Every multi-selection has a search field above the options and a checkbox on the left. Type part of a name to filter the list. Clearing the search restores all rows. Filtering never clears a selection. Check the selected count before saving. This applies to managers, access lists, user lists, login exceptions, OTP exceptions, the global blocklist and custom locations.

Actions such as deletion, removing a location, changing a lock, restoring a version or exporting a private key open a confirmation dialog. Check the action and target before continuing. Choose **Cancel** or press Escape to leave the record unchanged.

## Hosts and streams

To use a dedicated hostname for this gateway, choose [**Management console**](proxy.md#local-management-console) as the host type. This destination uses HTTPS and passes the browser to Public for management sign-in. It never forwards the API. Only administrators can configure it. A standard proxy pointing at the Docker host's port 81 filters the cookies the console needs.

Click a host name to open the first concrete source address in a new tab. The link keeps the source path and uses HTTPS when the host serves it. Wildcard-only hosts have no single address to open. Click the rest of the row or focus its ID and press Enter to edit the host.

The **Hosts** table shows ID, name and status first, followed by domains or source paths, host type and authentication. Each source has its own line. Use the play or pause button in the last column to enable or disable a host. On proxy hosts, the barrier toggles maintenance mode. The status shows **Active**, **Disabled** or **Maintenance**. Only administrators see the trash button. **Host type** identifies a proxy, redirect, 404 response or local management console. **Authentication** shows the host login method. With **No authentication**, Angie still checks network restrictions, locks and global blocks through the management service. A management console host always requires the console's own sign-in.

For a proxy host, enter a hostname or a hostname with a path in **Domains / Sources**. Enter the backend hostname or IP and optional folder in **Destination**. Select the scheme and port separately.

| Source | Destination | Incoming path | Upstream path |
| --- | --- | --- | --- |
| `example.org/sub1/sub2` | `backend/app` | `/sub1/sub2` | `/app` |
| `example.org/sub1/sub2` | `backend/app` | `/sub1/sub2/a?x=1` | `/app/a?x=1` |
| `example.org/sub1/sub2` | `10.0.0.5` | `/sub1/sub2/a` | `/a` |
| `example.org` | `backend/app` | `/a` | `/app/a` |

Angie replaces the prefix using the URI in `proxy_pass` after checking access. Paths are case-sensitive. `/sub1/sub20` does not match `/sub1/sub2`. Use literal folder names without percent escapes, query strings or relative segments. Only the hostname is used for certificates. Redirection and 404 hosts take bare domains.

Keep each domain in one enabled host record. Disjoint paths on the same domain may share that record. Custom locations are relative to each source and keep their own access rules. For GUI sign-in on a path-only domain, the authorized return to `/` leads to its first source folder. Applications generating absolute links may need their public base URL configured.

In host and stream editors, hover over an information icon, focus it with the keyboard or tap it to see the Angie directive and its effect. Fields handled by YSNP identify the responsible component. **Pages** groups maintenance, offline fallback and gateway error responses. **No authentication** hides the application sign-in controls and turns off host Authorization forwarding on save. Network access rules still apply.

**Managers** assigns management accounts to a service. Management permission does not grant application access.

**Filters** assigns ordered [path rules](request-filters.md) and a deny response to the host. Administrators maintain reusable sets under **Access → Filters** in the sidebar. Use **Advanced → Custom locations** for a separate order under a prefix.

**Access** controls the network decision. **Login** selects authentication and eligible application user lists. For hosts, **Skip login for permitted clients on these lists** appears in Login immediately before **Skip OTP only · IP and network lists**. Streams keep the full login exception in Access. **Combine network and login** applies when a login method is active.

| Network decision | AND | OR |
| --- | --- | --- |
| Allow | Require login unless an exemption applies | Allow without login |
| Deny | Reject the request | Allow a successful login |

The [HTTP-01 exception](access.md#evaluation-order) is shown below the deny lists. For regular traffic with login disabled, only network rules apply. Global blocks, hard locks and required Cloudflare connections still take precedence. With **OR**, even a client on a service deny list can authenticate. **Default allow** with **OR** can expose the service without a password.

For example, to allow an office network without a password and require everyone else to sign in, set **Default deny**, select the office list under **Allow lists**, choose **OR** and enable a login method. To restrict access to signed-in office users, keep the same network settings and choose **AND** without exemptions.

When application authentication is enabled, the **Login** tab’s **Sign-in protection** section below the save controls shows locks and whitelist entries for the selected host or stream. Save a new service first so it has its own scope. Administrators manage the rules. Assigned managers can release soft locks for that service. Rules are submitted separately from the service editor. Save other edits before changing a lock.

## User lists and access lists

In **User lists**, create a local list and add members with individual passwords. Only explicitly assigned lists grant application access.

**Access lists** define network criteria. Choose **IP / Networks & Ranges / DNS**, **Countries** or **IP feeds**. Address lists accept mixed entries, one per line. Only lists containing exclusively static IP addresses, CIDR networks or ranges are eligible for OTP exceptions. See [network policies](access.md).

Choose **Save changes** or the specific operation. For [sensitive actions](auth.md#sensitive-actions), confirm in the dialog with your management password and a fresh authenticator code if enrolled. Cancel to keep editing. Each approval applies to one submission.

## Security settings

Open **Settings → Security** as an administrator. **Login delay** defaults to five seconds. The retry setting accepts 2 to 60 seconds. Sign-ins enforce a minimum of five seconds even with a shorter setting. TOTP Only always waits five seconds after an incorrect code. The submit button stays locked until the server answers. [Sign-in protection](auth.md) describes separate limits for each client network and service.

**Landlock enforcement** shows the enforced supervisor ABI and the Management, Angie and Public service boundaries. The supervisor installs the first layer before launching services. Each worker inherits those restrictions and narrows access by role. An unavailable kernel policy prevents normal startup. See [filesystem access](architecture.md#filesystem-access).

**Additional URL redaction terms** accepts up to 32 literal terms, one per line. Built-in terms remain active. Choose a [URL policy](monitoring.md#choosing-how-much-of-a-url-to-save) on each host or stream. Only subsequent log writes use the new settings.

## Time and monitoring

Setup suggests the browser's time zone. Under **Settings → Management → Server time zone**, select an installed IANA zone and save. The console displays event times in the browser's zone. Stored timestamps remain UTC.

Administrators can open **Operations → Monitoring** to copy the generated key and see the scrape URL for the current address. **Require API key** is on by default. Without a key, all clients allowed by the network policy can read metrics, host names and certificate names. An externally mounted token file takes precedence. See [monitoring setup](monitoring.md).

**Operations → Monitoring → Enable monitoring** controls traffic collection. Switching it off stops the collectors and live log refresh, hides dashboard measurements and disables `http://SERVER-IP:82/metrics`. Login and authorization records remain available. Under **Prometheus access**, [choose IP allow lists](monitoring.md#restrict-the-source-ip) to limit scraping. Leave all lists unchecked to remove the source IP restriction. Select **Save** and confirm in the dialog to apply the collection, IP restrictions and key policy in one change.

## Text logs

For remote logs, configure [Settings → VictoriaLogs](victorialogs.md). Remote reads use the configured instance and never substitute local results. Use **Logs** for sign-in and certificate detail in this mode.

By default, **Logs** reads the [archives in `/data/logs`](monitoring.md#saving-access-events). Managers can inspect events in their assigned scope. Administrators can also review service errors, certificate activity and historical logs carried forward from an older installation. Keep access archives private.

The newest entries appear at the bottom. Turn off **Follow** to keep your reading position during refreshes. Every text log opens with **Follow** enabled, including **Unassigned**. Access events refresh on the interval set under **Settings → Angie**, other text logs every five seconds.

Administrators can select **Management** under **Logs → Access → Scope** to inspect console requests. **Logs → Management** contains only internal Rust service notices. Both are restricted to administrators.

In **Logs → Access**, select **All**, **Blocked** or **Allowed** under **Decision** and [search by country, URL or status](monitoring.md#searching-access-logs). For example, `AT /api 5xx | DE 404` matches Austrian server errors under `/api` or German 404 responses. The info icon explains how to combine terms.

## Trusted reverse proxies

Open **Settings → Network**. This list applies to management, HTTP hosts and stream sign-in pages. TCP and UDP traffic uses the direct peer. For example, if a load balancer at `10.0.0.5` forwards requests and sanitizes their IP headers, enter `10.0.0.5`. The built-in Angie passes the actual TCP peer to the gateway automatically. Leave the list empty when clients connect directly. Each row accepts one external proxy IP, CIDR or DNS name. Remove unwanted rows and save the settings. Compare the connected peer and effective client after saving.

Only trust proxies that sanitize forwarding headers. The gateway walks X-Forwarded-For from right to left while the current hop is trusted, falling back to X-Real-IP when the chain is empty. This affects client network rules, locks and OTP exemptions. Cloudflare-only hosts use a separate check of the peer and CF-Connecting-IP.

## Reviewing access and configuration changes

The signed-in sidebar shows the running application’s package version (for example, **v0.1.4**), Rust compiler version and Angie version. **Updates → Running** also shows the full Git revision when available. Local builds use the version in `rust/Cargo.toml`. Staging a release leaves the running version unchanged until activation. Public sign-in pages omit the version panel.

Text log windows have a dedicated vertical scrollbar. **Logs → Sign-ins** shows management and service sign-ins in a table with result filters and lock controls. All other log tabs, including **Changes**, display up to 500 matching entries as text, oldest first. Turn off **Follow** to read earlier entries while updates continue. The scope filter also applies to configuration changes.

With local reads, **Access** shows the original UTC lines from each service’s daily file in `/data/logs`. Use **Load older entries** to read rotated files and **Return to latest** to resume live refresh. Use **General → Persist access logs** on each host or stream. This switch defaults to on, as do the separate **Unassigned HTTP** and **TLS rejected** switches under **Monitoring**. Monitoring must be active. Turning persistence off leaves earlier lines available until expiry. See [saving access events](monitoring.md#saving-access-events) for filtering, retention and disk usage.

On **Certificates**, expand **Certificate checks · ACME & DNS request log** to see up to 500 events from the current UTC day, oldest first. Use **Refresh log** to load new events. The window opens at the latest entry.
