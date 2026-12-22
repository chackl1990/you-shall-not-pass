# Management console

## Forms and selections

Record tables show the local ID in the first column. Use the host ID to match Grafana series. Migration tables label source identifiers separately from local IDs.

The record editor stays 3% of the viewport height from the top as you switch tabs. The main area is at most 1,000 pixels wide. Select a record row or focus its name and press Enter to open a 660-pixel editor with one setting per row. The editor fits smaller screens. Close it with Escape or the close button. Links and action buttons inside a row retain their own actions. Under **Hosts → General → Domains / Sources**, use **Add domain** and **Remove** to maintain the list. Use the label or the switch to change a setting. Save the form to apply changes unless the control explicitly saves immediately, such as **Certificates → Let's Encrypt requests**.

Every multi-selection has a search field above the options and a checkbox on the left. Type part of a name to filter the list. Clearing the search restores all rows. Filtering never clears a selection. Check the selected count before saving. This applies to managers, access lists, user lists, login exceptions, OTP exceptions, the global blocklist and custom locations.

Actions such as deletion, removing a location, changing a lock, restoring a version or exporting a private key open a confirmation dialog. Check the action and target before continuing. Choose **Cancel** or press Escape to leave the record unchanged.

## Hosts and streams

The **Hosts** table shows ID, name and status first, followed by domains or source paths, host type and authentication. Each source has its own line. Administrators can delete the host from the last column. **Host type** shows whether NGINX forwards the request, redirects it or returns a 404. **Authentication** shows the configured login method. **No authentication** means the host does not prompt for credentials. Network restrictions and global blocks still apply.

For a proxy host, enter a hostname or a hostname with a path in **Domains / Sources**. Enter the backend hostname or IP and optional folder in **Destination**. Select the scheme and port separately.

| Source | Destination | Incoming path | Upstream path |
| --- | --- | --- | --- |
| `example.org/sub1/sub2` | `backend/app` | `/sub1/sub2` | `/app` |
| `example.org/sub1/sub2` | `backend/app` | `/sub1/sub2/a?x=1` | `/app/a?x=1` |
| `example.org/sub1/sub2` | `10.0.0.5` | `/sub1/sub2/a` | `/a` |
| `example.org` | `backend/app` | `/a` | `/app/a` |

NGINX replaces the prefix using the URI in `proxy_pass` after checking access. Paths are case-sensitive. `/sub1/sub20` does not match `/sub1/sub2`. Use literal folder names without percent escapes, query strings or relative segments. Only the hostname is used for certificates. Redirection and 404 hosts take bare domains.

Keep each domain in one enabled host record. Disjoint paths on the same domain may share that record. Custom locations are relative to each source and keep their own access rules. For GUI sign-in on a path-only domain, the authorized return to `/` leads to its first source folder. Applications generating absolute links may need their public base URL configured.

**Managers** assigns management accounts to a service. Management permission does not grant application access.

**Access** controls the network decision. **Login** selects authentication and eligible application user lists. **Combine network and login** applies when a login method is active.

| Network decision | AND | OR |
| --- | --- | --- |
| Allow | Require login unless an exemption applies | Allow without login |
| Deny | Reject the request | Allow a successful login |

With login disabled, only network rules apply. Global blocks, hard locks and required Cloudflare connections still take precedence. With **OR**, even a client on a service deny list can authenticate. **Default allow** with **OR** can expose the service without a password.

For example, to allow an office network without a password and require everyone else to sign in, set **Default deny**, select the office list under **Allow lists**, choose **OR** and enable a login method. To restrict access to signed-in office users, keep the same network settings and choose **AND** without exemptions.

**Sign-in protection** shows locks and whitelist entries for a saved host or stream. Save a new service first so it has its own scope. Administrators manage the rules. Assigned managers can release soft locks for that service. Rules are submitted separately from the service editor. Save other edits before changing a lock.

## User lists and access lists

In **User lists**, choose the authentication source when creating a list. Local accounts use passwords stored by the gateway. LDAP over TLS checks credentials at the configured directory. Both require explicit membership. To change the source, create a new list and reassign the service. See [LDAP setup](ldap.md).

**Access lists** define network criteria. Choose **IP / Networks & Ranges / DNS**, **Countries** or **IP feeds**. Address lists accept mixed entries, one per line. Only lists containing exclusively static IP addresses, CIDR networks or ranges are eligible for OTP exceptions. See [network policies](access.md).

## Time and monitoring

Setup suggests the browser's time zone. Under **Settings → Management → Server time zone**, select an installed IANA zone and save. The console displays event times in the browser's zone. Stored timestamps remain UTC.

Administrators can follow **Prometheus** on the overview. The setup page at `/monitoring` shows the full scrape URL for the current address. Use a management address reachable by the scraper. The `/metrics` endpoint allows keyless reads by default. A configured scrape secret requires a dedicated bearer token. See [monitoring setup](monitoring.md).

## Text logs

Open **Logs** for Nginx access and error text. Managers can filter access events for assigned services. Only administrators see Nginx errors, **Ruby-Management** and **Ruby-Public**. The Ruby views keep the latest 500 selected events per process in memory. Management records configuration changes, certificate tasks and failures. Public records renderer startup, page renders and communication failures at the private pipe boundary. Neither view mirrors raw console output or form contents.

The newest entries appear at the bottom. Turn off **Auto-scroll** to keep your reading position during refreshes. The browser remembers this setting across log tabs. Access events refresh on the interval set under **Settings → Nginx**, Ruby events every five seconds and grouped Nginx diagnostics every minute.

## Trusted reverse proxies

Open **Settings → Network**. The built-in Nginx passes the actual TCP peer to Ruby automatically. Leave the list empty when clients connect directly. Each row accepts one external proxy IP, CIDR or DNS name. Remove unwanted rows and save the settings. Compare the connected peer and effective client after saving.

Only trust proxies that sanitize forwarding headers. Ruby walks X-Forwarded-For from right to left while the current hop is trusted, falling back to X-Real-IP when the chain is empty. This affects client network rules, locks and OTP exemptions. Cloudflare-only hosts use a separate check of the peer and CF-Connecting-IP.
