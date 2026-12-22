# Directory-backed access lists

Use an LDAP user list for applications whose users have predictable bind
DNs. Create the list as an administrator, enter the LDAPS connection settings,
add the allowed members explicitly, and assign the enabled list to the host
or stream. A valid directory account alone grants no access. Directory
members cannot sign into the management interface.

| Field | Example | Meaning |
|---|---|---|
| `ldap_host` | `ldap.example.org` | Plain DNS name or IP matching the directory certificate |
| `ldap_port` | `636` | LDAPS listener, 1–65535 |
| `ldap_dn` | `uid={username},ou=People,dc=example,dc=org` | Distinguished name for a direct user bind |

The first attribute value must be exactly `{username}`. For example, the
entry for `alice` above binds as `uid=alice,ou=People,dc=example,dc=org`.
Member usernames are case-sensitive and use 1–128 ASCII letters, digits or
characters in `._@+-`. Change passwords through the directory. There is no
service-account search, automatic group import or provisioning.

Connections use TLS 1.2 or newer from the first byte. Both the certificate
chain and server identity must validate against the container trust store.
For an internal CA, install the CA certificate in the container's trusted
certificate bundle before use. A self-signed management certificate has no
effect on directory trust. Never configure a directory endpoint you do not
control or trust. It receives credentials during the bind.

Failed verification, unavailable servers, empty passwords and failed binds
all reject authentication for that member. The TCP connection timeout is
three seconds and the full bind budget is five seconds. Basic Auth performs
a bind on each authenticated request. Prefer a form login for busy sites.
The local test in `app/test/directory_test.rb` starts a disposable TLS listener
and exercises a real LDAPv3 bind with synthetic credentials.
