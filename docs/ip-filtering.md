---
aliases:
  - "IP filtering, locks and whitelist precedence"
tags:
  - ysnp/access
---

# IP filtering, locks and whitelist precedence

[Handbook](README.md) · [Reusing the login forms](login-forms.md) · [Network access and sign-in protection](access.md)

Use this decision order when implementing another entry point. Keep the network decision separate from permission to authenticate. See [network operations](access.md) for list sources, refresh failures and response settings.

## Establish the client address

Start with the socket peer. Normalize IPv4-mapped addresses. In [the access policy](../rust/src/access.rs), accept forwarded addresses only behind configured trusted proxies. Walk X-Forwarded-For from right to left while the current hop is trusted. Stop at the first untrusted address. X-Real-IP is a fallback. Configure only proxies that control these headers. A direct client must never select its own rate-limit key.

On Cloudflare-only hosts verify the actual edge against current Cloudflare ranges before trusting CF-Connecting-IP. Missing or expired edge ranges fail closed. Both the edge and verified visitor must pass applicable global restrictions. A verified edge alone does not identify a particular Cloudflare customer.

## Evaluate a request

**Port 80 exception.** Check [HTTP-01 routing](http01-traffic.svg) separately. A matching active local proof for the domain and token takes priority over backend passthrough. For the eligible challenge path, GET or HEAD without a query can reach the proof from any address, even under a global ban or hard lock. Configured passthrough also admits eligible requests between local tests. Keep normal checks on unrelated paths and unmatched tokens without passthrough.

1. Reject a global blocklist match. Even an administrator with a whitelist entry is subject to this rule.
2. Enforce any required Cloudflare connection.
3. Combine active global and service lock records. Ignore expired records. Apply the strongest matching type in the table below.
4. Evaluate the applicable host, path or stream lists. Combine that result with the configured login mode.
5. Check any required session, credentials or stream grant before forwarding. Apply soft locks at sign-in.

| Priority | Record | Effect |
| --- | --- | --- |
| 1 | Whitelist | Suppresses matching hard and soft locks and automatic IP lock counting |
| 2 | Hard lock | Denies access even with a valid session |
| 3 | Soft lock | Blocks new logins even with correct credentials. Existing valid GUI sessions can continue. Basic checks credentials on each request |

Type takes priority over prefix length. For example, a host whitelist for `192.0.2.7` can override a global hard lock on `192.0.2.0/24` on that host alone. Removing the exception exposes the original lock again if still active. A global blocklist covering the same subnet wins throughout. Review the scope before whitelisting any shared address.

Lock rules can identify an address, CIDR, inclusive range or DNS name. Choose a finite lifetime (one hour, one day or seven days) or no expiry. Automatic soft locks use an exact IP, or an IPv6 /64 after [repeated locks in that network](login-throttling.md#persistent-failures-and-recovery), and have no expiry. [Recent login history](login-throttling.md) affects only temporary account limits.

## Combine lists and login

| Allow match | Deny match | Local decision |
| --- | --- | --- |
| No | No | Default rule, initially Allow |
| Yes | No | Permit |
| No | Yes | Deny |
| Yes | Yes | Conflict rule, initially Deny |

| Login policy | Local permit | Local deny |
| --- | --- | --- |
| Disabled | Forward | Reject |
| AND | Require login unless an exception applies | Reject |
| OR | Skip login | Allow authentication, even on a local Deny match |

**OR with Default Allow can expose a service to everyone.** For a private service choose Default Deny, Allow `192.0.2.0/24`, Deny `192.0.2.9`, Deny wins and AND. The .9 client is rejected. Other clients on that subnet must log in. An outside client cannot log in. Switching to OR would allow .9 and outside clients to authenticate.

A full login exception skips authentication for permitted clients. An OTP-only exception uses assigned IP and network lists and keeps a required password in place. On TOTP Only it removes the sole factor for eligible clients, subject to the soft lock. It cannot remove management TOTP. Neither exception overrides a global denial or hard lock. A whitelist alone never supplies a local Allow match or a login.

## Enforce and verify

[Generated Angie routes](../rust/src/routes/live.rs) match each request to a server-selected policy. For [simple network checks](access.md#native-ip-checks), the [route generator](../rust/src/routes/network.rs) uses the same compiled ranges and decision table as the Rust gateway. It shares identical maps across hosts and limits the generated maps to 4,096 prefixes, 256 variables and 512 KiB. Larger policies use the gateway.

The [source worker](../rust/src/feeds/native.rs) publishes temporary, empty files for positive DNS matches under the current resolver settings. Angie checks their presence and validity. A missing file cannot establish that an address is absent from a deny list. The gateway resolves uncertain decisions, including lists with more than eight DNS references per policy or names with more than 64 addresses. Test both a permitted and a denied client on each affected network after applying a change.

For [authenticated streams](proxy.md#tcp-and-udp), keep the browser grant open even when a network exception applies. Check the source address and current grant. A one-minute admission window controls new connections independently of login throttling. Established relays periodically recheck permission.

Inspect access reasons such as `global_block`, `cloudflare_required`, `hard_lock`, `deny_list` and `default_deny`. A silent close can appear as 444 in the log. A 403 response is also configurable. Use [shell recovery](recovery.md#unblock-from-the-shell) only for the supported management and global controls.
