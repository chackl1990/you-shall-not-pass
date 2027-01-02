---
aliases:
  - "Login limits and protection against account lockout"
tags:
  - ysnp/access
---

# Login limits and protection against account lockout

[Handbook](README.md) · [Local recovery](recovery.md) · [Reusing the login forms](login-forms.md)

A service is the management console (`admin`), one host (`hosts:<id>`) or one stream (`streams:<id>`). Resolve the [client address](ip-filtering.md) before looking up counters. A shared proxy address would give unrelated clients the same failure history.

## Keep three decisions separate

| Check | Key | Trigger and lifetime |
| --- | --- | --- |
| Temporary account limit | Service, digest of lowercase username, stage | 5 failures in a fixed 60-second window |
| Temporary network limit | Service, IPv4 address or IPv6 /64, stage | 5 failures in a fixed 60-second window |
| Temporary service limit | Service and stage | 60 failures in a fixed 60-second window |
| Correct password limit | Application service and digest of lowercase username | 30 correct passwords on the sign-in form in a fixed 60-second window |
| Automatic soft lock | Service and exact client IP, across usernames. IPv6 /64 after 16 locked addresses | 5 consecutive recorded failures, persists until released |

Each temporary window starts with its first recorded failure. Later failures do not extend its deadline. Check all applicable budgets before verifying credentials. If several are exhausted, use the longest remaining wait, rounded up to whole seconds. A rejected retry does not constitute another password check. A busy form can return HTTP 429 with `Retry-After`. The delay on a wrong credential is a separate control (default 5 seconds, configurable from 2 to 60 seconds). TOTP Only always delays a wrong code by 5 seconds.

Password and OTP stages have separate budgets. Count unknown names the same way as existing names. Two lists with the same username on one host share the account budget. A failure on another host uses its own budget. No temporary counter creates a permanent ban on a username.

Checking a correct password costs as much as checking a wrong one. The correct password limit keeps one account from occupying the access checks of all services. Only someone who knows the password can reach it. HTTP Basic clients repeat their credentials on every request, so an identical successful check is remembered for up to 30 seconds per route, independent of the client address. IP rules, limits and locks are still evaluated for each request.

## How recent successful logins protect a user

[FormLimits](../rust/src/throttle.rs) remembers up to **five distinct successful networks per service and lowercase username**. This history lives in process memory. It is separate from the audit log and the browser's Remember me setting.

1. After completed named authentication, derive the address key using `Access.rate_address`. IPv4 uses the exact address. IPv6 uses the /64 prefix.
2. Remove an existing entry for that network and insert it at the newest position with a fresh 86,400-second monotonic deadline. A sixth distinct network evicts the least recently successful one.
3. On a password or OTP attempt, look up the same service, name and network. While the deadline is in the future, omit the account counter both when checking limits and when recording failures. Leave the counter in place for everyone else.
4. Continue to enforce the network and service budgets, IP rules, delays and all required credentials. Sensitive-action confirmation gets no such exception.

A completed Basic login can refresh the entry on each authenticated request. A successful named management API login also qualifies. Viewing a page with an existing GUI session, passing only the first step of a pending login or entering an anonymous TOTP Only code does not establish a named success.

The management and portal limiters each bound the history to 4,096 service/name pairs and the failure table to 4,096 keys. Updates run under a mutex. Expiry is checked on access without a timer or database query. Eviction or a management restart can remove the exception early. Anyone sharing a public IPv4 address or /64 can share the account-limit exception for that name. They still need valid credentials.

### Worked example

Alice signs in to host 7 from `192.0.2.10` at 09:00. At 10:00 five unrelated networks each submit one wrong password for Alice on host 7 within the same window.

| Next attempt | Expected result |
| --- | --- |
| Alice at 192.0.2.10 on host 7 | Password verification remains available if other checks pass |
| Alice on a new network on host 7 | Wait for the account window to expire, even with a correct password |
| Alice on host 8 | Host 7's counter and remembered network have no effect |
| Five wrong attempts from 192.0.2.10 itself | The network limit and persistent IP soft lock still apply |

Without another successful login the original exception expires at 09:00 the following day. A success at 13:00 refreshes only that network until 13:00 the following day. Repeating a success from one network five times consumes one slot.

## Persistent failures and recovery

[The login handler](../rust/src/access.rs) updates the exact address counter in a database transaction. A successful authentication before the fifth failure clears that consecutive count. Temporary budgets retain their own deadlines. A matching lock or whitelist suppresses further automatic lock counting. The fifth recorded failure creates a soft lock with no automatic expiry. Even correct credentials then fail on a new login. Waiting a minute or restarting the application cannot remove that record.

An IPv6 client can change its address within its /64 at will. Once 16 addresses in the same /64 are locked on one service, a single lock for the whole /64 replaces them. This can affect everyone behind the same connection. Locks created by an administrator stay unchanged.

Automatic locks never expire or replace older ones. They are limited to 8,192 per service and 32,768 in total, half of the overall lock limit. At the limit existing locks stay active and correct sign-ins from other addresses keep working. Further addresses remain subject to the temporary limits but get no new permanent lock, and the container log reports `Automatic lock limit reached`. The exception is an address in an IPv6 /64 with an existing automatic lock on that service. Then the whole /64 is locked. Remove obsolete locks to free space.

Check [lock precedence](ip-filtering.md) first. Managers can release soft locks for assigned resources. Use an administrator for hard locks and whitelist changes. For a locked management console follow [shell recovery](recovery.md#unblock-from-the-shell).

The [throttle tests](../rust/src/throttle.rs) use a controlled clock for expiry and eviction. Include both short-lived backoff and durable address locks when checking a restart.
