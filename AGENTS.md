# YouShallNotPass

This private project targets Nginx Proxy Manager v2.17.1 feature parity before a stable release. Keep a testable gap list under docs. No public licensing decision has been made.

- Use Rust, SQLite, Angie OSS and local Tabler assets in one Docker container. Support AMD64 and ARM64, bridge and host networks. Keep the UI in English, with a left sidebar. Show local browser times and persist UTC.
- No tenants. Enforce role, resource and operation authorization server-side. Admin and manager roles never grant application access. Managers can edit assigned resources, assign existing application lists, see scoped logs and lift scoped soft locks. Only admins manage list contents, accounts, hard locks, security whitelists, custom directives and system settings.
- No precreated lists. Global blocks take priority except for exact port 80 HTTP-01 requests with an active matching proof or enabled host passthrough. Never log credentials, codes, cookies or challenge contents. Fail closed if policy, identity or certificate configuration is invalid. Authenticated streams require live browser authorization. Display the shared-IP warning.
- Preserve distinct legacy Basic credentials when importing SQLite. Report ambiguity, keep imports inactive for review and never write to the source. Never execute imported scripts.
- Use built-in DNS adapters or validated JSON provider definitions. Validate generated config with angie -t before reload. Keep secrets and runtime data outside source control.
- Test locally during development. Run rusttest on pull requests and pushes to main and rust-dev. Publish container images through the release workflow. Require a successful rusttest run for the exact update commit.
- Run the full tests described in README and add policy, authorization, import and negative-path coverage for changes. Verify container startup and both architectures before release. Document remaining gaps honestly.
- Keep management users separate from application list members. Applications use only local lists with explicit membership. Do not add directory authentication. Never fall back to the management store or reuse application credentials for the management API.
- An OTP exemption may use static IP and network lists only. Keep it separate from full login bypass. Never skip a management factor.
- Minimize public information. Omit product, dependency, service and version details from unauthenticated responses, headers, assets and errors. Test successful and denied paths.
