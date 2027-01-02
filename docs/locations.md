---
aliases:
  - "Custom proxy locations"
tags:
  - ysnp/routing
---

# Custom proxy locations

[Handbook](README.md) · [TLS certificates](certificates.md) · [Angie routing and streams](proxy.md)

Administrators can route selected prefixes to a different upstream under **Hosts → Edit → Advanced → Custom locations**. Add a location and enter the prefix, protocol, destination and port. The optional destination path changes how Angie forwards the matching prefix. Save the host to apply the complete configuration.

For example, set the path prefix to `/api/`, use HTTP, enter `backend/v2/` as the destination and set port 8080. A request to `/api/items` reaches `backend:8080/v2/items`. Enter just `backend` to preserve the entire request path.

Angie selects the longest matching configured prefix. A custom root `/` takes precedence over the host's default upstream. Prefixes must be unique. The namespaces `/_gate`, `/_nrg` and `/.well-known/acme-challenge` are reserved.

Prefixes are case-sensitive, but many application servers ignore case. If ignoring case would select a location with a different access policy, filter order or access directive, Angie rejects the request with HTTP 400. With a protected `/admin/` location, `/ADMIN/` is therefore refused. Configure another spelling as its own location if the application needs it. Locations that differ only in their destination are not affected. Hosts with their own `location` directives under additional Angie directives are excluded from this check.

## Filters

A location inherits the ordered [request filter sets](request-filters.md) from its host. Expand the location and choose **Filters → Add set** to replace the host order. Test the complete incoming path including the location prefix. Remove all local sets to inherit again. The host supplies the response for **Deny**.

## Access policy

| Selection | Effect |
| --- | --- |
| Inherit from host | Keeps the host’s network, login and exemption settings. New locations begin here. |
| Block all | Refuses the location, including unresolved imported permissions. |
| Network rules only | Uses the location’s allow and deny lists and removes the host login requirement on this prefix. |
| Basic authentication | Uses the location’s network policy and at least one enabled application user list. |

An explicit policy replaces the host's network and sign-in choices. Host locks, the global blocklist and Cloudflare requirements continue to apply. Use AND to require both network permission and credentials. OR allows either condition to grant access, so Default Allow with OR can make the prefix public. Only forward Authorization headers to a trusted service.

Editing an API-linked access policy in the visual editor detaches the location from that shared policy. An upstream-only edit retains the link. Verify imported access assignments before activating the host. Review all additional Angie directives carefully because they can alter routing and access enforcement.

## JSON editing

The editor updates the same JSON array that is submitted with the host. Switch to **JSON** to inspect or edit it directly, then back to **Editor** for a visual review. Use `[]` to remove every custom location. Unknown location metadata is preserved when a supported field changes. Unsupported policy shapes stay in the JSON view for manual review. Invalid JSON prevents submission.

Use a [disposable local gateway](development.md) to check a location. Save a synthetic path, reopen the host, compare the JSON and visual editor, then check an allowed and a denied request to the location and to the parent host.
