---
aliases:
  - "Reusing the login forms"
tags:
  - ysnp/access
---

# Reusing the login forms

[Handbook](README.md) · [Login limits and protection against account lockout](login-throttling.md) · [IP filtering, locks and whitelist precedence](ip-filtering.md)

Start with the [operator guide](auth.md) for enrollment and account settings. This guide follows a request from the browser to the authorization decision. Keep the form renderer, credential verifier and resource policy separate when reusing the design.

## Choose the security boundary

| Entry point | Login and challenge routes | Authority |
| --- | --- | --- |
| Management HTTPS, normally port 81 | `/login` and `/login/challenge` | `admin` scope, enabled administrators or managers with assigned permissions |
| Application host | `/_gate/login` and `/_gate/challenge` | `hosts:<id>`, assigned enabled lists |
| Stream browser panel | `/_gate/login` and `/_gate/challenge` | `streams:<id>`, assigned enabled lists |
| Outer protection of a management host | `/_access/login` and `/_access/challenge` | Separate outer ticket, then management authentication |

The outer gate maps its routes to the internal gateway handlers and uses separate cookies including `__Host-nrg_access`. Passing it confers no console rights. Derive the service from the validated route and configuration. Never accept a service ID or role from a hidden field as proof of access.

For public forms Angie routes to [Ruby-Public](https://github.com/chackl1990/you-shall-not-pass/blob/main/app/lib/public_portal.rb). It renders the fixed pages and forwards only [permitted operations](https://github.com/chackl1990/you-shall-not-pass/blob/main/app/lib/portal_policy.rb) over the private channel. Ruby-Management checks credentials and issues scoped tickets. Angie can ask management directly for a request decision. Recheck authorization on protected requests even if the browser skipped the login page entirely.

## Select the mask

| Mode | Browser interaction | Server decision |
| --- | --- | --- |
| First setup | Open `/_gate/setup` and submit username, token, password and confirmation | Only while uninitialized. Obtain a one-use, ten-minute token with `docker compose exec gate ruby bin/ysnp setup-token` |
| GUI password | Username and password, optionally Remember me | Check enabled identity, service membership and password. Apply any required change or second factor |
| GUI with TOTP | Password followed by verification or enrollment | Keep a pending ticket until the second step succeeds |
| TOTP Only | Code without username, recovery or Remember me | Check enabled service keys. Apply network and service protection without a named account |
| HTTP Basic | Native browser credential prompt over HTTPS | Validate on every request. Member GUI TOTP does not add a second factor to Basic |

Use the [IP policy](ip-filtering.md) before deciding whether a login exception applies. Use [failure budgets](login-throttling.md) before expensive password work. Passwords require at least ten characters when set. The verifier uses Argon2id and dummy password work for ineligible identities. Give a generic failure response. A matching username in another list does not establish membership here.

## Cross-check the browser and the server

The [template](https://github.com/chackl1990/you-shall-not-pass/blob/main/app/views/auth.erb), [browser script](https://github.com/chackl1990/you-shall-not-pass/blob/main/app/public/auth.js), [form processor](https://github.com/chackl1990/you-shall-not-pass/blob/main/app/lib/auth_form.rb) and [routes](https://github.com/chackl1990/you-shall-not-pass/blob/main/app/lib/auth_routes.rb) implement one protocol. Serve the page and script over trusted HTTPS. The extra envelope relies on the integrity of the delivered script.

1. Render a same-origin form with hidden `_csrf` and `_form`. Secret controls start disabled. JavaScript removes their submission names before enabling them. If the script or required browser crypto fails, keep submission closed. Never accept a plaintext fallback.
2. Issue a 104-character hexadecimal form value containing an eight-character timestamp, 32 random hex characters and a 64-character HMAC-SHA256. Bind it to the service, client IP, CSRF value, current authentication token, operation and login mode. The signing key lives in management memory. Reload after ten minutes or a management restart.
3. POST the operation and `_form` to the matching challenge endpoint with `X-CSRF-Token`. Check the token against `__Host-csrf`, validate the supplied Origin and verify the binding. Keep the exchange same-origin, uncached and free of redirects.
4. Return a 64-hex-character challenge ID and public key. Bind this challenge to the specific form as well. Store the encrypted private key with a 90-second deadline. A replacement for the same binding invalidates its predecessor. Independent tabs have distinct form values.
5. The browser generates an ephemeral X25519 key pair. Derive an AES-256-GCM key from the shared secret using HKDF-SHA256 with the UTF-8 challenge ID as salt and `secure form submission` as info. Use a fresh 12-byte IV and authenticate the ID as additional data.
6. Send `_sealed` as JSON with `id`, `key`, `iv` and `data`. The last three are Base64 encodings of the browser's SPKI public key, IV and ciphertext with its 16-byte authentication tag. Include `_csrf` and `_form` in the final POST.
7. Validate the binding again and consume the matching challenge transactionally before decrypting. Reject expired, replayed or mismatched submissions. Require a fresh challenge for a retry.

Limit the URL-encoded body to 32,768 bytes. Require unique flat lowercase field names, valid percent escapes and no control characters. Reject query parameters on portal form POSTs. Validate each operation's fields independently. The sealed payload contains a flat object of strings.

| Operation | Ordinary application fields | Sealed fields |
| --- | --- | --- |
| Password login | Username and eligible remember choice | `password` |
| Verify code | No credential in the outer fields | `code` |
| Setup | Username and timezone | `token`, `password`, `confirm` |
| Password change | Form controls | `password`, `new_password`, `confirm` |

## Complete the session

Pending verification or enrollment lasts five minutes. Use `/_gate/verify` for the pending step and `/_gate/change` for a forced password change. Provide a QR code and manual secret for enrollment. Verify six-digit SHA-1 TOTP in the previous, current or next 30-second step. Record consumption atomically and reject reused or older steps. The eight single-use recovery codes apply to password-based second-factor verification.

Replace tickets on state changes. Only an active ticket grants normal access. Keep the random token in a Secure, HttpOnly, SameSite=Strict cookie with Path=/ and a scope-specific name such as `__Host-s_<12 hex characters>`. Store a digest server-side. Check expiry, boot identity and current authorization state including membership and credential changes. Default lifetimes are 12 hours or 30 days when remembered, subject to the absolute limit. Stream panels cannot use Remember me.

Use `/_gate/account` for self-service and POST to `/_gate/logout` to invalidate the ticket. For sensitive console actions the browser requests a separate one-use challenge with operation `/action-confirmation`. It seals the target path, action, password and optional authenticator code. Management consumes the challenge before the resource transaction and checks the path and action against the actual submission. A rollback cannot restore the challenge. Approval exists only on that request. A read-only preview can identify routine host and stream edits. The server repeats its decision inside the save transaction. The [API](api.md) retains its own token-based policy.

## Acceptance checks for another implementation

- Open two tabs. Complete one form and verify that replay fails while the independent form can still request its own challenge.
- Change the client address, operation, service, CSRF cookie or login mode between steps. Require a fresh form.
- Disable JavaScript. Ensure no password reaches an ordinary form field or URL.
- Attempt a protected request with a pending ticket. Verify denial, then complete verification and check ticket rotation.
- Remove membership and retry with the previous cookie. Verify access is denied.

Compare [form tests](https://github.com/chackl1990/you-shall-not-pass/blob/main/app/test/auth_form_test.rb), [login binding tests](https://github.com/chackl1990/you-shall-not-pass/blob/main/app/test/login_form_binding_test.rb) and [OTP binding tests](https://github.com/chackl1990/you-shall-not-pass/blob/main/app/test/totp_form_binding_test.rb).
