---
aliases:
  - "Filters"
tags:
  - ysnp/routing
---

# Filters

[Handbook](README.md) · [Hosts](proxy.md) · [Custom locations](locations.md) · [Logs](monitoring.md)

A filter set is a named, ordered list of path rules. Assign the same set to several hosts or combine several sets on one host. There is no global assignment. A new set has no effect until someone assigns it. Editing a shared set changes every assignment on the next successful configuration apply.

Before selecting a location, Angie rejects single and double dot segments and control bytes in the original path with HTTP 400. This includes percent-encoded forms and dot segments followed by a semicolon. Dots inside filenames are allowed.

Angie also rejects original paths that application servers can route differently: a leading double slash, backslashes, segments ending in exactly two dots and path parameters containing an encoded slash. Percent-encoded forms are included. These rules apply to every host, even without filters. Query strings are unaffected. An application that needs such a path, for example a file name with a backslash, cannot receive it through the gateway. Recreate the container to load the updated Angie configuration.

## Path parameters

Some application servers remove semicolon parameters before routing. For example, they may treat `/shop/item;version=2` as `/shop/item`. Angie compares both paths against the generated locations and their filter rules. Both must select the same location and access policy and produce the same filter action, including the destination of a redirect. The comparison never rewrites the forwarded request. Existing target folder mappings still apply. Only the original filter result contributes to hit counts.

An application URL such as `/shop/item;jsessionid=abc` can therefore continue to work. A conflicting decision returns HTTP 400 before forwarding. Angie also rejects parameter-only segments, paths with parameters on more than eight segments, and parameterized paths on hosts with custom routing directives that it cannot compare. These checks cover literal and percent-encoded semicolons. Semicolons in query strings and cookies are unaffected.

Management, sign-in endpoints and stream portals do not accept path parameters. TCP and UDP traffic has no URL path. A browser grant remains scoped to the selected stream and client IP.

## Edit a filter set

Open **Filters → Add filter** or select **Edit** on an existing set. The dialog opens in **Text list** mode. Paste one path pattern per line. For example, these three lines create three rules.

```text
*.php
/admin/**
/v?/item[0-9]
```

Each nonempty line becomes a separate rule. The lines in a text box share the action, case setting and redirect destination. Choose **Add list** to start a new group with different settings. The arrows move the entire group.

Switch to **Individual rules** to reorder one path, change its action or case setting, or see its own hit count. Switching back groups only adjacent rules with identical settings, preserving the evaluation order. The limit of 64 rules applies to the whole set.

Expand **Example filters** and select a pattern to append a case-insensitive Deny rule. The examples only change the open draft. Use **Test path** to check it, then **Save changes** to apply it or **Cancel** to discard it.

## Block PHP files except one endpoint

1. As an administrator, open **Filters → Add filter**. Name the set `PHP paths`. Leave **If no rule matches** at **Continue to the next set**.
2. Expand **Example filters**. Under **PHP with an exception**, choose **Add both rules**.
3. Check the order. The first rule allows exactly `/health.php`. The second denies `*.php` in any letter case, including an appended path such as `/index.php/extra`.
4. Use **Test path** with `/health.php`, `/HEALTH.PHP`, `/app/index.php` and `/app/index.html`. Expect Allow, Deny, Deny and no match. Save the set.
5. Open **Hosts → Edit → Filters**. Choose **404 · Not found** under **Response for Deny**. Select `PHP paths`, click **Add set** and move it into position with **↑** and **↓**. Test the order and save the host.

To use different filters under `/reports/`, open **Advanced → Custom locations**, expand that location and add its own sets. The first local assignment replaces the complete host order for this location. Removing the last local assignment restores inheritance. The host response code applies in both cases. Location access and sign-in policies are independent of filter inheritance.

Administrators create, edit, test and delete sets and configure custom locations. Managers can assign existing sets, change the order and select a response on their assigned hosts. Remove a set from all hosts and locations, including disabled hosts, before deleting it.

## Path matching

Angie selects the location and evaluates the normalized path (`$uri`) before replacing the upstream prefix. For a location `/reports/`, use `/reports/private/**` to match its private subtree. A source folder also remains part of the path. Query strings, headers, request methods and bodies play no part in the match. The blocking actions **Deny**, **404** and **Drop** always ignore letter case, including for previously saved rules. For example, `*.php` also blocks `/app/index.PHP` and `/app/index.PhP`. **Allow**, **Log only** and **Redirect** retain their **Case sensitive** setting, so a redirect can lead from `/Docs` to `/docs`. Do not use Redirect to protect a path. An earlier matching Allow rule still takes priority.

Many application servers run `/index.php` for a request such as `/index.php/extra` (PATH_INFO). A blocking glob that ends in a file extension therefore also covers every path below that file. The extension must start with a letter, `?` or a character class, so `/v1.0` and `*.*` keep their usual scope. To keep one of these paths reachable, add an Allow rule before it. Regular expressions are never extended. Use `~ [.]php/` as an additional rule next to `~ [.]php$`.

| Pattern | Matches | Outside the match |
| --- | --- | --- |
| `/login` | `/login` | `/login/` |
| `*.php` | `/index.php`, `/app/index.php`, `/index.php/extra` when blocking | `/file.php.txt` |
| `/*.php` | `/index.php` | `/app/index.php` |
| `/*` | `/images` | `/`, `/images/icon.svg` |
| `/**` | The root and every depth | — |
| `/admin/*` | `/admin/profile` | `/admin/`, `/admin/users/1` |
| `/admin/**` | `/admin/`, `/admin/users/1` | `/admin` |
| `/docs/**/v?.txt` | `/docs/v1.txt`, `/docs/en/v2.txt` | `/docs/v10.txt` |
| `/api/v[0-9]/users` | `/api/v3/users` | `/api/v12/users` |
| `~ ^/api/v[0-9]+/` | `/api/v12/users` | `/other/api/v1/items` |

A leading slash anchors a glob at the root. Without one it may start at any directory boundary. A single `*` stays within a segment. A standalone `*` segment needs at least one character. Use `**` across directories, `?` for a single character, `[abc]` for a character class and `[!abc]` for its complement. Add a separate exact rule for a directory without its trailing slash if needed.

A leading `~` selects a limited regular expression syntax shared by the tester and Angie. Use anchors, a dot, character classes, escapes such as `\.` or `\d`, and simple `+`, `*` and `?` quantifiers. Anchor explicitly with `^` and `$` when needed. Groups, alternatives, inline flags, backreferences and arbitrary Angie directives are excluded. Use a separate rule for each alternative.

## First match and responses

Angie evaluates sets and rules from the top down. The **first matching rule ends the filter evaluation**. On a miss, the set either continues to the next set or denies immediately. If all sets continue, ordinary routing applies.

| Action | Result after access checks |
| --- | --- |
| Allow | Continue to ordinary host or location handling. Later filters are skipped. |
| Deny | Use the host's response. Choose 403 (default), 404, 410, 418, 429, 444, 451 or 503. |
| 404 | Return 404 regardless of the host setting. |
| Drop (444) | Close the connection without an HTTP response. |
| Redirect (302) | Send a fixed local path or HTTPS URL. Choose a destination outside the matching rule to avoid a loop. |
| Log only | Mark the match as a log event and continue ordinary handling. Later filters are skipped. |

The filter decision cannot grant access. Global blocks, host and location network policies, sign-in requirements and other request guards still apply. An access denial can therefore take precedence over a filter response, including a redirect.

Filters run in Angie on application routes for proxy, redirect and dead hosts. The management console, streams, private gateway routes, ACME handling and the initial HTTP-to-HTTPS upgrade keep their existing behavior.

## Testing and monitoring

**Test path** evaluates the current draft in the set editor. The host and location testers use the selected order, saved sets and current host response. Enter a normalized, decoded ASCII path starting with `/`, up to 2,048 characters, without a query string or fragment. The tester checks the selected rules only. It makes no upstream request, performs no login and does not increment counters.

With monitoring enabled, **Filters** shows total hits per set. Open a set for rule counts and any default-deny hits. A match counts once across all assignments, even if an access check changes the final status. A miss that continues adds no hit. Changes to rules, their order or the default reset the set's counters. Renaming a set or reordering assignments on a host preserves them.

The collector writes counts in batches. Allow one log interval and reopen the page to see updates. Detailed access logs follow the existing host privacy and retention settings. For example, `filter=PHP paths #12/2 deny` identifies set 12, rule 2 and its action. Rule 0 means default deny. The filter label contains no submitted path or query string. Turning monitoring off pauses logging and counting while Angie keeps enforcing the rules.

The editor accepts up to 256 sets, 64 rules per set and 16 distinct sets in each order. Patterns use up to 256 printable ASCII characters and eight repetitions. The generated configuration also has an overall size limit. Angie checks the configuration before activation.
