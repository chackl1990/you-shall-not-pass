# HTTPS management API

The API listens on the management interface. Use the certificate's hostname and trust its CA. API requests do not accept GUI session cookies. Login clients use HTTPS JSON instead of the interactive form envelope. No credentials or bearer tokens belong in URLs.

## Tokens

Send `POST /api/v1/tokens` with `Content-Type: application/json` and an object containing `identity` (Gate username) and `secret` (password). The optional `scope` must be `user`. A successful response contains an opaque `token` and an ISO 8601 `expires` timestamp. Send the token as `Authorization: Bearer <token>` for subsequent requests.

* When `requires_2fa` is true, send the `challenge_token` and a six-digit string `code` to `POST /api/v1/tokens/2fa` within 120 seconds from the same IP. A challenge is consumed once. Finish TOTP enrollment and required password changes in the management GUI beforehand.
* Management IP policy, locks, attempt logging and user assignments apply to API clients. Only management users can sign in. Local user list members and LDAP identities cannot authenticate to the management API.
* Access tokens last one hour. Revoke the current token with `DELETE /api/v1/tokens`. Renew by signing in again. Account revocation and credential changes invalidate tokens.
* API responses omit raw Nginx directives, TOTP keys, passwords and hashes. Rejected requests return JSON errors with a status of 401, 403, 404, 405 or 422.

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

All writes that send a body use a JSON object up to 1 MiB. Use numeric IDs, JSON booleans and arrays of integers for references. Administrators may create and delete. Managers can update their assigned resources subject to management restrictions. A native creation defaults to disabled. The response is 201 with the new ID. Example request body for `POST /api/v1/hosts`:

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

Assign the intended `allow_ids`, `user_list_ids` and `certificate_id` before activation. Use `otp_bypass_ids` for network lists exempt from the second factor and `bypass_ids` for full login exemptions. User list summaries expose only ID, name, type and enabled status. Configure HTTPS for authenticated services. A partial PUT preserves unspecified values. Do not send the record ID as a body field. Configure advanced Nginx fragments, secrets and enrollment via the management UI.

## NPM-style compatibility routes

Disable the compatibility routes with `NPM_API=0`. Native `/api/v1/` endpoints remain available. On the NPM stream endpoints, a TCP stream with a certificate uses TLS termination. In native requests set `stream_tls` explicitly.

* Token and challenge requests also accept the path prefix `/api/tokens`. The user and report endpoints accept `/api/users/me` and `/api/reports/hosts`.
* NPM-style list, create, read, update, delete, enable and disable operations use `/api/nginx/{proxy-hosts,redirection-hosts,dead-hosts,streams}` with the same ID and action suffixes. Common fields include `domain_names`, `forward_scheme`, `forward_host`, `forward_port`, `ssl_forced`, `forward_domain_name`, `forward_http_code`, `forwarding_host`, `forwarding_port`, `tcp_forwarding` and `udp_forwarding`. Creation uses NPM's enabled-by-default behavior.
* Administrators can read summaries at `GET /api/nginx/certificates`, `GET /api/users` and `GET /api/audit-log`. Append a numeric ID to query one record.

Compatibility is partial. Clients that parse JWTs locally, rely on token refresh, expansion/filter parameters, exact response metadata, legacy permission levels, impersonation, logs, certificate operations, Access List CRUD, arbitrary advanced directives or user management must be adapted. A nonzero NPM access_list_id is rejected rather than ignored. Use native access assignments for new services. Empty advanced_config and access_list_id zero never remove existing Gate restrictions. See [the full target inventory](npm-feature-matrix.md).
