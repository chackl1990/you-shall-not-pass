---
aliases:
  - "HTTPS management API"
tags:
  - ysnp/development
---

# HTTPS management API

[Handbook](README.md) · [Test a checkout with the published image](development.md) · [Architecture and data boundaries](architecture.md)

The API is available only through Angie on HTTPS port 81. First sign in to the console in the same browser and complete any required second factor or password change. Send API requests from the same origin with the browser session cookies. Use the certificate's hostname and trust its CA. Keep cookies, credentials and bearer tokens out of URLs and logs.

Angie returns an empty 404 before browser authentication, including for token issuance. The optional Angie console hostname always returns 404 for API paths. A valid browser session alone cannot authorize an API operation. The token must belong to the same management account. Signing out or letting the browser session expire blocks further use until a new interactive sign-in. Standalone token-only clients cannot connect.

## Tokens

Send `POST /api/v1/tokens` with `Content-Type: application/json` and an object containing `identity` (YouShallNotPass username) and `secret` (password). The optional `scope` must be `user`. A successful response contains an opaque `token` and an ISO 8601 `expires` timestamp. Send the token as `Authorization: Bearer <token>` for subsequent requests.

* When `requires_2fa` is true, send the `challenge_token` and a six-digit string `code` to `POST /api/v1/tokens/2fa` within 120 seconds from the same IP. A challenge is consumed once. If you have just used a code to sign in to Public, wait for the next code before completing the API challenge. Finish TOTP enrollment and required password changes in the management GUI beforehand.
* Management IP policy, locks, attempt logging and user assignments apply to API clients. Only management users can sign in. Local user list members cannot authenticate to the management API.
* Access tokens last one hour. Revoke the current token with `DELETE /api/v1/tokens`. Rotate a valid token with `GET /api/v1/tokens`. Only one concurrent refresh can consume the old token. Account revocation and credential changes invalidate tokens.
* Summary responses omit raw Angie directives, TOTP keys, passwords and hashes. Explicit enrollment, recovery-code generation and private-key export return sensitive data exactly for those operations. After the browser check, rejected API requests return JSON errors with a status of 401, 403, 404, 405 or 422.

## Confirmation for service changes

A fresh management token has a five-minute confirmation window. After it expires, include `X-Confirm-Password` and, when enrolled, an unused `X-Confirm-Code` in the HTTPS request. Never log these headers. Confirmation applies to the current token and does not change its role. Rotation does not extend the window.

The native and NPM-compatible endpoints require confirmation for host and stream creation, deletion, activation and routing or access changes. Native list writes and NPM access-list writes also require it. A name-only service update or read needs no extra confirmation. An unconfirmed protected request returns HTTP 403 without saving the change.

## Native endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/v1/users/me` | Read current user |
| GET | `/api/v1/reports/hosts` | Count accessible proxy, redirect, dead host and stream resources |
| GET | `/api/v1/{users,user_lists,certificates,audit}` | Administrator summaries and latest 100 audit records. Append an ID to read a single record |
| GET, POST | `/api/v1/lists` | List or create network access lists as administrator |
| GET, PUT, DELETE | `/api/v1/lists/{id}` | Read, update or delete an access list. Feed URLs are write-only |
| GET, POST | `/api/v1/{hosts,streams}` | List visible resources or create a resource |
| GET, PUT, DELETE | `/api/v1/{hosts,streams}/{id}` | Read, update supplied fields or delete a resource |
| POST | `/api/v1/{hosts,streams}/{id}/{enable,disable}` | Change activation state |

Send a JSON object up to 1 MiB. Certificate validation and upload also accept multipart forms. Use numeric IDs, JSON booleans and arrays of integers for references. Administrators may create and delete. Managers can update their assigned resources subject to management restrictions. Native and NPM-compatible responses apply the console's field visibility rules to lists, details and saved records. Managers cannot read manager assignments, custom locations, private CA bundles or ACME passthrough settings. While passthrough is enabled, a manager cannot change the destination address of the host.

A native creation defaults to disabled. The response is 201 with the new ID. Use the following body to stage an example host with `POST /api/v1/hosts`.

```json
{
  "name": "Office wiki",
  "type": "proxy",
  "domains": ["wiki.example.test"],
  "scheme": "http",
  "target": "wiki",
  "port": 8080,
  "default_rule": "deny",
  "login": "gui_totp",
  "logic": "and",
  "enabled": false
}
```

Native hosts accept `filter_ids` as an ordered array of existing [request filter](request-filters.md) IDs and `filter_code` as an integer, for example `{"filter_ids":[12,8],"filter_code":404}`. An empty array removes the host assignment. Use the console to manage sets and location overrides.

Native proxy hosts accept independent boolean fields for uploads (`proxy_request_buffering`, administrator only for changes) and responses (`proxy_buffering`). Both default to `false` on new, existing and imported hosts. GET reflects explicit host directives. Enabling request buffering starts with a `128k` buffer. Use [Hosts → Edit → Advanced](proxy.md#uploads-and-request-buffering) to change its size. The upload limit applies in both modes.

Native hosts accept separate boolean `http2` and `http3` fields for client connections. Both default to `true` when the host serves HTTPS, including with HTTP backends. GET reports both as `false` on HTTP-only hosts. Send `{"http2":false}` or `{"http3":false}` in a partial PUT to disable one. Streams accept `http3` for the HTTPS sign-in page. The setting does not affect the TCP or UDP stream itself.

On `POST /api/v1/hosts`, omit `certificate_id` or send `null` to match all source domains automatically. A matching wildcard takes priority over an exact certificate. An explicit certificate ID takes precedence. If there is no match, the ID stays empty. On update, omitting the ID preserves the assignment and sending `null` clears it.

Check the intended `allow_ids`, `user_list_ids` and `certificate_id` before activation. Use `otp_bypass_ids` for network lists exempt from the second factor and `bypass_ids` for full login exemptions. User list summaries expose only ID, name, type and enabled status. Configure HTTPS for authenticated services. A partial PUT preserves unspecified values. Do not send the record ID as a body field. Configure advanced Angie fragments, secrets and enrollment via the management UI.

Native proxy hosts accept `upstream_http_version` as a string (`"1.1"`, `"2"` or `"3"`). Missing values on legacy records read as `"1.1"`. The value `"2"` allows HTTP/2, HTTP/1.1 and HTTP/1.0. The value `"3"` also allows HTTP/3. Each destination uses the highest available version within that limit and keeps its configured TLS policy. To allow QUIC on an existing HTTPS host, send `{"scheme":"https","websockets":true,"upstream_http_version":"3"}` and ensure all custom destinations already use HTTPS. Explicit requests for upstream HTTP/2 or HTTP/3 require HTTPS on the host and all targets, regardless of the WebSocket switch. New native proxies default to WebSocket upgrades on. With `websockets` enabled, classic upgrades use HTTP/1.1 on the same destination port. Incompatible values return 422. A partial edit removing HTTPS without specifying the upstream version resets it to `"1.1"`. The `http2` and `http3` flags refer to the client-facing listener. Explicit `http3:true` includes HTTP/2. A partial edit setting only `http2:false` also disables HTTP/3. See [upstream requirements](proxy.md#upstream-http-version).

## NPM-style compatibility routes

For native streams, `connection_mode` is `restricted` (new native stream default) or `unrestricted` (IP-wide, insecure; legacy default). It controls new connections and associations only when browser authentication is enabled. Changing it revokes old browser grants. NPM-compatible endpoints do not expose or overwrite this field. See [TCP and UDP](proxy.md#tcp-and-udp).

Disable the compatibility routes with `NPM_API=0`. Native `/api/v1/` endpoints remain available. On the NPM stream endpoints, a TCP stream with a certificate uses TLS termination. In native requests set `stream_tls` explicitly and supply a numeric `certificate_id` when enabling TCP termination. Administrators can use `auth_certificate_id` for the separate browser sign-in certificate. Send `"auto"` to match the authorization hostname, a certificate ID to choose one or `null` for the default self-signed certificate. Existing streams with only `certificate_id` retain their previous browser identity.

* Token and challenge requests also accept the path prefix `/api/tokens`. The user and report endpoints accept `/api/users/me` and `/api/reports/hosts`.
* NPM-style list, create, read, update, delete, enable and disable operations use `/api/nginx/{proxy-hosts,redirection-hosts,dead-hosts,streams}` with the same ID and action suffixes. Common fields include `domain_names`, `forward_scheme`, `forward_host`, `forward_port`, `ssl_forced`, `forward_domain_name`, `forward_http_code`, `forwarding_host`, `forwarding_port`, `tcp_forwarding` and `udp_forwarding`. Creation uses NPM's enabled-by-default behavior.
* Administrators can read summaries at `GET /api/nginx/certificates`, `GET /api/users` and `GET /api/audit-log`. Append a numeric ID to query one record.

### Accounts and authorization

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/`, `/api/schema` | Authenticated health and, for administrators, an OpenAPI route index |
| GET, POST | `/api/users` | List management accounts or create a management account |
| GET, PUT, DELETE | `/api/users/{id}` | Read a profile, update metadata or delete another account |
| PUT | `/api/users/{id}/auth` | Set a password with `type: "password"` and `secret`. Own changes require `current` |
| PUT | `/api/users/{id}/permissions` | Assign exact management resources to an ordinary user |
| GET, POST, DELETE | `/api/users/me/2fa` | Check status, begin enrollment or disable optional TOTP |
| POST | `/api/users/me/2fa/enable`, `/api/users/me/2fa/backup-codes` | Confirm enrollment or generate eight replacement recovery codes |

Use the numeric ID or `me` for the current management user. Only an administrator can edit profiles or manage other accounts. To create a user, provide `name`, `nickname`, `email`, `roles` and an `auth` object containing `type` set to `password` and `secret` with at least 10 characters. Role arrays are empty or contain only `admin`. Optional flags include `is_disabled`, `totp_required` and `force_change`. The initial email becomes the permanent username. An account requires either administrative rights or at least one resource assignment to sign in.

Get exact assignments with `?expand=permissions`. A permissions write replaces assignments for each category supplied. Omitted categories are unchanged. Only explicit `manage` with a nonempty ID array or `hidden` with an empty array is supported. Use `visibility` set to `user` and keep access lists and certificates hidden. A request granting rights beyond this model is rejected. For example, to assign one proxy host and remove stream rights, send the following object.

```json
{"proxy_hosts":"manage","streams":"hidden","meta":{"proxy_host_ids":[12],"stream_ids":[]}}
```

TOTP enrollment is limited to the caller. A pending secret and provisioning URI expire after five minutes and are tied to both the bearer token and the client IP. Enable, disable and recovery-code replacement require a six-digit `code` in the JSON body. Avoid codes in query strings, including for DELETE. Required TOTP cannot be disabled this way. Credential and permission changes invalidate sessions and tokens for the changed user. Sign in again after activation or recovery-code replacement.

### NPM access lists

Use `GET, POST /api/nginx/access-lists` and `GET, PUT, DELETE /api/nginx/access-lists/{id}`. These composite records join a local user list with ordered IP rules. The importer creates compatible records for supported NPM lists. Never assume a source primary key survived migration. Use the YouShallNotPass-issued ID in `access_list_id` on proxy hosts or individual locations.

* `clients` contains ordered objects with `directive` set to `allow` or `deny` and `address` set to an IP, CIDR or `all`. A nonempty set has an implicit deny. Overlapping ranges retain first-match behavior.
* `items` contains objects with `username` and `password`. Omit the password of an existing username to retain it. Replacing `items` removes omitted accounts. New passwords follow the current minimum length. Responses return usernames only. A single write accepts up to 100 members and 1,000 network entries.
* Set `satisfy_any` to combine network and credentials with OR. Set `pass_auth` only if a trusted upstream needs the Authorization header. An empty policy is rejected. An omitted or zero access list ID preserves existing host restrictions. Use the administrator editor to deliberately remove protection.
* Updating a composite policy also updates linked proxy hosts and locations. Use `?expand=proxy_hosts` to inspect links. Remove assignments before deletion. Changes to component networks through the native API are rejected to protect rule order. Keep component lists consistent when editing in the GUI.
* Supplying a replacement location array is rejected if the old array contains access overrides, request filters or advanced directives. Use the host editor in that case. API calls cannot clear the migration review requirement.

### Certificates

Use `/api/nginx/certificates` for the compatibility format and `/api/v1/certificates` for native records. Both support GET and POST, GET or DELETE by ID, and the operations below. All require an administrator.

| Method | Suffix | Behavior |
| --- | --- | --- |
| GET | `/dns-providers` | Enumerate installed scripts and empty JSON credential templates |
| POST | `/test-http` | Check HTTP-01 routing through the local Angie listener for up to 20 names in `domains`. Each domain gets a temporary in-memory proof open to all IPs for that exact token, ahead of device passthrough. Concurrent tests return 503. For external checks use the [admin-only Let’s Debug form](certificates.md#test-http-01-routing). This API never submits to third parties |
| POST | `/validate` | Validate supplied certificate files without changing stored material |
| POST | `/{id}/upload` | Upload or replace an imported certificate. On renewal the existing key may be reused |
| GET | `/{id}/download` | Download a ZIP of the public certificate and chain. Private-key export requires `include_private_key=true` and a fresh password in the `X-Confirm-Password` header. Protect this header from logging |
| POST | `/{id}/renew` | Queue renewal for a managed certificate |
| POST | `/{id}/revoke` | Request issuer revocation of an unassigned ACME certificate. Requires JSON `confirm` set to true and accepts an optional `reason` code |

For NPM custom certificates, POST with `provider` set to `other` and a `nice_name`. Upload `certificate`, `certificate_key` and optional `intermediate_certificate` as JSON or multipart PEM fields. A placeholder is not assignable until validation succeeds. Use `provider` set to `letsencrypt`, a `domain_names` array and explicit `meta.letsencrypt_agree` for ACME. Set `meta.letsencrypt_email` or use the account's email. The default is staging. Explicitly set `meta.staging` to false for production. For DNS-01 set `meta.dns_challenge` to true and supply `dns_provider`, `dns_provider_credentials` and optional `propagation_seconds` in the same object. Credentials follow the selected [DNS provider's credential fields](dns-providers.md). Generated ACME keys use ECDSA. Native creation accepts the YouShallNotPass fields from the [certificate guide](certificates.md) with `type` set to `self_signed`, `internal`, `import` or `acme`.

### Settings, logs and compatibility limits

GET `/api/settings` lists the default site. GET and PUT `/api/settings/default-site` accept the NPM values `congratulations`, `404`, `444`, `redirect` or `html` with optional `meta.redirect` or `meta.html`. Use `GET /api/logs/sources` to list visible resources. Example log request for a manager or administrator with access to host 12 follows.

```text
GET /api/logs/tail?type=host&host_type=proxy&host_id=12&channel=error&lines=50
```

When [VictoriaLogs](victorialogs.md) is the selected read source, the local-only endpoints `/api/logs/tail` and `/api/audit-log` (including individual records) return HTTP 503. Use the console **Logs** views for remote data.

Host logs expose sanitized access summaries. The error channel selects HTTP statuses of 400 and higher. Administrators may also request `type=system` for audit events or `type=letsencrypt` for current ACME status. These sources use projected fields. Raw Angie diagnostics and external Certbot logs remain unavailable. Up to 1,000 matching lines can be selected in the bounded source window. Use `search` for case-insensitive text filtering within these summaries. Host, user, access list and certificate collections support a `query` filter.

### Application revisions and read-only manager preview

An administrator can request `GET /api/version/check`. The response reports the installed revision and the supervisor's last verified newer target. A successful check with no newer release returns a null target and `update_available: false`. Before the first check and after a failed check both fields are null. The endpoint never starts a download or a new check. See [application updates](updates.md).

Manager preview defaults to disabled. Set `GATE_MANAGER_PREVIEW=1` to enable `POST /api/users/{id}/login` for administrators. Require an authenticated administrative bearer token and send a fresh password using the `X-Confirm-Password` header. Protect this header from logging. The target must be an enabled non-administrator assigned to a service. Issuance is audited. Use the preview in the issuing administrator’s authenticated browser session. The resulting read-only bearer can read the manager's own profile, reports, visible services and scoped logs. It cannot change resources, mint or renew tokens, authenticate to an application or enter the management GUI. It expires within five minutes and depends on the client IP, enabled preview mode, current assignments and a live, unchanged parent token. Rotating or deleting the parent invalidates the preview.

### Coverage

The route index covers all 70 method/path pairs in the [NPM v2.17.1 inventory](npm-feature-matrix.md), plus certificate revocation and token deletion. This is path coverage only. Token formats, security restrictions, required fields, metadata, filters, expansions, log sources, certificate processing and some error codes differ. The authenticated schema is an operation index without complete request and response models. Use the [local Rust checks](development.md#local-checks) for API verification.
