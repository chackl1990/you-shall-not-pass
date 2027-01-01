// Shared screens for managed and read-only installations. No sign-in code is put in
// a URL. Each sensitive operation has its own single-use confirmation field.
use serde::Deserialize;
use std::fmt::Write;

static MANAGED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
pub(super) fn managed() {
    let _ = MANAGED.set(());
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Channel {
    Release,
    Prerelease,
    #[serde(rename = "main")]
    Retired,
    Custom(String),
}

#[derive(Deserialize)]
struct Status {
    channel: Channel,
    selected: Option<String>,
    previous: Option<String>,
}

pub(super) fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

// Signed forms keep only the transport fields. The reusable dialog asks for
// the current password and, when enabled, the authenticator code on submit.
pub(super) fn confirmation(factor: bool) -> String {
    let code = if factor {
        r#"<input type="hidden" name="admin_code" disabled data-secret>"#
    } else {
        ""
    };
    format!(
        r#"<span data-confirmation hidden><input type="hidden" name="admin_password" disabled data-secret>{code}</span>"#
    )
}
pub(super) const LOG_ICON: &str = "M5 3h14v18H5z M9 8h6 M9 12h6 M9 16h4";
pub(super) const TRASH_ICON: &str = "M4 6h16M9 6V3h6v3m-9 0 1 15h10l1-15m-8 4v7m4-7v7";

pub(super) fn dialog_fields(factor: bool) -> String {
    let code = if factor {
        r#"<label class="form-label">Authenticator code<input class="form-control" type="password" inputmode="numeric" name="admin_code" autocomplete="one-time-code" maxlength="6" required disabled data-secret></label>"#
    } else {
        ""
    };
    format!(
        r#"<div class="my-3"><label class="form-label">Confirm your password<input class="form-control" type="password" name="admin_password" autocomplete="current-password" required disabled data-secret></label>{code}</div>"#
    )
}
pub(super) fn secure(csrf: &str, form: &str) -> String {
    format!(
        r#"{}<input type="hidden" name="_form" value="{}">"#,
        hidden(csrf),
        escape(form)
    )
}
pub(super) fn hidden(csrf: &str) -> String {
    format!(
        r#"<input type="hidden" name="_csrf" value="{}">"#,
        escape(csrf)
    )
}
// The anonymous page shares the portal's local stylesheet, without a
// product name, logo, administration assets or credentials in the URL.
pub(super) fn login(csrf: &str, message: &str) -> String {
    let hidden = hidden(csrf);
    let status = if message.is_empty() {
        String::new()
    } else {
        format!(
            r#"<div class="alert alert-danger" role="alert">{}</div>"#,
            escape(message)
        )
    };
    format!(
        r#"<!doctype html>
<html lang="en" data-bs-theme="light">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="referrer" content="same-origin">
  <title>Access</title>
  <link rel="stylesheet" href="/login/form.css">
  <script src="/login/auth.js" defer></script>
</head>
<body>
<div class="page page-center">
  <main class="container container-tight py-5">
    <div class="card card-md">
      <div class="card-body">
        <h1 class="h2 mb-3">Sign in</h1>
        {status}
        <p class="text-secondary">Enter the latest one-time code from the server console. It expires after 10 minutes.</p>
        <form method="post" action="/login" data-login>
          {hidden}
          <label class="form-label" for="token">One-time code</label>
          <input id="token" class="form-control mb-3" type="password" name="token" autocomplete="one-time-code" spellcheck="false" required>
          <button type="submit" class="btn btn-primary w-100 mt-2">Sign in</button>
        </form>
      </div>
    </div>
  </main>
</div>
</body></html>"#
    )
}

#[derive(Default, Deserialize)]
pub(super) struct Software {
    angie: Option<String>,
    restart: bool,
    #[serde(default)]
    migration: bool,
    #[serde(default)]
    public_required: bool,
    #[serde(default)]
    public_started: bool,
    #[serde(default)]
    supervisor_abi: Option<u32>,
    #[serde(skip)]
    timezone: &'static str,
    #[serde(skip)]
    connection: Option<(std::net::IpAddr, std::net::IpAddr)>,
}
impl Software {
    fn labels(&self) -> String {
        let version = ysnp::APP_VERSION;
        let angie = self
            .angie
            .as_deref()
            .filter(|v| !v.is_empty())
            .unwrap_or("—");
        let rust = env!("YSNP_RUST_VERSION");
        format!(
            "<dt>YouShallNotPass</dt><dd>{version}</dd><dt>Rust</dt><dd>{rust}</dd><dt>Angie</dt><dd>{}</dd>",
            escape(angie)
        )
    }
}

#[test]
fn sidebar_shows_the_running_binary_version_instead_of_a_revision() {
    let revision = "a".repeat(40);
    let software: Software = serde_json::from_value(serde_json::json!({
        "current": revision, "angie": "1.12.8-r0", "restart": true
    }))
    .unwrap();
    let labels = software.labels();
    assert!(labels.contains(concat!(
        "<dt>YouShallNotPass</dt><dd>v",
        env!("CARGO_PKG_VERSION"),
        "</dd>"
    )));
    assert!(!labels.contains(&revision[..12]));
    assert!(labels.contains("<dt>Angie</dt><dd>1.12.8-r0</dd>"));
}

// The projection belongs to the current authenticated request. Empty is
// used for preview pages and when the supervisor has no published version.
thread_local! {
    static VERSIONS: std::cell::RefCell<Software> = std::cell::RefCell::default();
}
pub(super) fn software(
    mut value: Software,
    timezone: &'static str,
    connected: std::net::IpAddr,
    effective: std::net::IpAddr,
) {
    value.timezone = timezone;
    value.connection = Some((connected, effective));
    VERSIONS.replace(value);
}
pub(super) fn supervisor_abi() -> Option<u32> {
    VERSIONS.with_borrow(|v| v.supervisor_abi)
}
pub(super) fn public_status() -> &'static str {
    VERSIONS.with_borrow(|v| {
        if v.public_started {
            "Enforced"
        } else if v.public_required {
            "Restarting"
        } else {
            "On demand"
        }
    })
}
pub(super) fn connection() -> Option<(std::net::IpAddr, std::net::IpAddr)> {
    VERSIONS.with_borrow(|v| v.connection)
}

fn nav_link(current: &str, path: &str, label: &str, icon: &str) -> String {
    let badge = if path == "/updates" && MANAGED.get().is_some() {
        let visibility = VERSIONS.with_borrow(|v| if v.restart { "" } else { " hidden" });
        format!(
            r#"<span id="restart-dot" class="ms-2 status-dot bg-orange" role="status" title="Restart required" aria-label="Restart required"{visibility}></span>"#
        )
    } else {
        String::new()
    };
    let active = if current == path {
        r#" selected" aria-current="page"#
    } else {
        ""
    };
    format!(
        r#"<li class="nav-item">
      <a class="nav-link{active}" href="{path}">
        <svg class="icon me-3" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="{icon}"/></svg>{label}{badge}
      </a>
    </li>"#
    )
}

// Match the shared console layout. Only expose routes implemented by the
// Rust server. Account operations remain separate from application access.
pub(super) fn administration(title: &str, hidden: &str, current: &str, content: &str) -> String {
    workspace(title, hidden, current, content, true, "")
}
pub(super) fn workspace(
    title: &str,
    hidden: &str,
    current: &str,
    content: &str,
    admin: bool,
    username: &str,
) -> String {
    let managed = MANAGED.get().is_some();
    let role = if admin { "Administrator" } else { "Manager" };
    let role = if managed && !username.is_empty() {
        format!(
            r#"<span class="text-truncate account-name">{}</span><span class="visually-hidden"> · {role}</span>"#,
            escape(username)
        )
    } else {
        role.to_string()
    };
    let logout = if managed { "/_gate/logout" } else { "/logout" };
    let initial = if admin { "A" } else { "M" };
    let users = nav_link(
        current,
        "/users",
        "Management users",
        "M8 7a4 4 0 1 0 8 0a4 4 0 1 0 -8 0 M4 21v-2a6 5 0 0 1 6 -5h4a6 5 0 0 1 6 5v2",
    );
    let accounts = nav_link(
        current,
        "/user_lists",
        "User lists",
        "M3 7h7v5H3z M14 7h7v5h-7z M6 12v5h12v-5",
    );
    let lists = nav_link(
        current,
        "/lists",
        "Access lists",
        "M9 5h12 M9 12h12 M9 19h12 M3 5h1 M3 12h1 M3 19h1",
    );
    let settings = nav_link(
        current,
        "/settings",
        "Settings",
        "M4 6h16 M4 12h16 M4 18h16 M9 4v4 M16 10v4 M7 16v4",
    );
    let policies = nav_link(
        current,
        "/security",
        "Network locks",
        "M12 3 3 6v5q1 7 9 10 8-3 9-10V6z M8 12l3 3 5-6",
    );
    let overview = nav_link(
        current,
        "/",
        "Overview",
        "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
    );
    let hosts = nav_link(
        current,
        "/hosts",
        "Hosts",
        "M3 4h18v6H3z M3 14h18v6H3z M6 7h1 M6 17h1",
    );
    let streams = nav_link(current, "/streams", "Streams", "M3 7h18l-4 -4 M21 17H3l4 4");
    let certificates = nav_link(
        current,
        "/certificates",
        "Certificates",
        "M4 4h16v13h-4 M8 17H4V4 M8 8h8 M9 15a3 3 0 1 0 6 0a3 3 0 1 0 -6 0 M10 18v4l2 -1 2 1v-4",
    );
    let providers = nav_link(
        current,
        "/dns-providers",
        "DNS providers",
        "M3 12a9 9 0 1 1 18 0a9 9 0 1 1 -18 0 M3 12h18 M12 3q-8 9 0 18q8 -9 0 -18",
    );
    let security = nav_link(
        current,
        "/locks",
        "Security",
        "M5 10h14v11H5z M8 10V7a4 4 0 0 1 8 0v3 M12 14v3",
    );
    let logs = nav_link(current, "/logs", "Logs", LOG_ICON);
    let inventory = nav_link(
        current,
        "/inventory",
        "Inventory",
        "M9 5h12 M9 12h12 M9 19h12 M3 5h1 M3 12h1 M3 19h1",
    );
    let npm = if managed && !VERSIONS.with_borrow(|v| v.migration) {
        String::new()
    } else {
        nav_link(
            current,
            "/migration",
            "NPM import",
            "M12 3v12 M7 10l5 5 5-5 M4 16v5h16v-5",
        )
    };
    let migration = nav_link(
        current,
        "/compatibility",
        "Migration check",
        "M12 3 3 6v5q1 7 9 10 8-3 9-10V6z M8 12l3 3 5-6",
    );
    let backups = nav_link(
        current,
        "/backups",
        "Backups",
        "M3 5h18v6H3z M3 13h18v6H3z M6 8h1 M6 16h1",
    );
    let monitoring = nav_link(
        current,
        "/monitoring",
        "Monitoring",
        "M2 12h5l3-9 4 18 3-9h5",
    );
    let updates = nav_link(
        current,
        "/updates",
        "Updates",
        "M3 12a9 9 0 1 1 3 6.7 M3 5v7h7 M12 7v9 M8 12l4 4 4-4",
    );
    let security = if managed { String::new() } else { security };
    let access = if admin {
        let filters = nav_link(
            current,
            "/filters",
            "Request filters",
            "M3 4h18l-7 9v6l-4 2v-8z",
        );
        format!("{users}{accounts}{lists}{filters}{certificates}{providers}{security}")
    } else {
        String::new()
    };
    let angie = nav_link(
        current,
        "/config",
        "Angie",
        "M8 6l-6 6 6 6 M16 6l6 6-6 6 M14 3l-4 18",
    );
    let maintenance = if admin && managed {
        format!("{monitoring}{backups}{angie}{npm}{updates}{settings}")
    } else if admin {
        format!("{monitoring}{backups}{angie}{npm}{migration}{updates}{settings}{inventory}")
    } else {
        String::new()
    };
    let versions = VERSIONS.with_borrow(Software::labels);
    let banner = if managed {
        ""
    } else {
        r#"<div class="col-auto"><span class="badge bg-orange-lt">Rust preview</span></div>"#
    };
    // The read-only preview has no managed editing controls. Account and
    // import forms can still request a credential dialog there.
    let approval = if managed || content.contains("data-confirmation") {
        include_str!("approval.html")
    } else {
        ""
    };
    let footer = if managed {
        VERSIONS.with_borrow(|v| {
            format!(
                r#"Server time zone · <span id="timezone">{}</span>"#,
                escape(v.timezone)
            )
        })
    } else {
        "Private testing only".into()
    };
    format!(
        r##"<!doctype html>
<html lang="en" data-bs-theme="light">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="referrer" content="same-origin">
  <title>{title} · YouShallNotPass</title>
  <link rel="icon" type="image/svg+xml" href="/_gate/icon.svg">
  <link rel="stylesheet" href="/_gate/tabler.min.css">
  <link rel="stylesheet" href="/_gate/gate.css">
  <link rel="stylesheet" href="/_gate/choices.css">
  <script src="/_gate/tabler.min.js" defer></script>
  <script src="/_gate/gate.js" defer></script>
  <script src="/_gate/diagnostics.js" defer></script>
  <script src="/_gate/forms.js" defer></script>
  <script src="/login/auth.js" defer></script>
  <script src="/_gate/choices.js" defer></script>
</head>
<body>
<div class="page">
  <aside class="navbar navbar-vertical navbar-expand-lg" data-bs-theme="dark">
    <div class="container-fluid">
      <button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#navigation" aria-controls="navigation" aria-expanded="false" aria-label="Toggle navigation"><span class="navbar-toggler-icon"></span></button>
      <a class="navbar-brand" href="/" aria-label="YouShallNotPass">
        <img src="/_gate/mark.svg" width="44" height="44" alt="">
        <span>YouShall<span class="brand-accent">NotPass</span></span>
      </a>
      <nav class="collapse navbar-collapse" id="navigation" aria-label="Management">
        <ul class="navbar-nav mx-2">
          <li class="nav-label">Workspace</li>
          {overview}
          {hosts}
          {streams}
          <li class="nav-label">Access</li>
          {access}
          {policies}
          <li class="nav-label">Operations</li>
          {logs}
          {maintenance}
        </ul>
        <dl class="sidebar-versions" aria-label="Software versions">
          {versions}
        </dl>
      </nav>
    </div>
  </aside>
  <div class="page-wrapper">
    <header class="navbar px-2">
      <div class="container-xl">
        <span class="text-secondary small"><span class="status-dot bg-green me-2"></span>Management console</span>
        <div class="ms-auto d-flex align-items-center gap-3">
          <button type="button" class="btn btn-icon btn-ghost-secondary" id="theme" title="Toggle color theme" aria-label="Toggle color theme">
            <svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path fill="currentColor" d="M12 3a9 9 0 0 1 0 18Z"/></svg>
          </button>
          <a class="d-flex align-items-center link-body-emphasis" href="/account" title="My account"><span class="avatar avatar-sm bg-teal-lt me-2" aria-hidden="true">{initial}</span>{role}</a>
          <form method="post" action="{logout}">{hidden}<button type="submit" class="btn btn-sm">Sign out</button></form>
        </div>
      </div>
    </header>
    <main class="container-xl py-3">
      <div class="page-header mb-3 mt-0"><div class="row align-items-center">
        <div class="col"><div class="page-pretitle">Administration</div><h1 class="page-title">{title}</h1></div>
        {banner}
      </div></div>
      {content}
      {approval}
    </main>
    <footer class="footer mt-auto"><div class="container-xl d-flex flex-wrap gap-1 justify-content-between"><span>YouShallNotPass</span><span>{footer}</span></div></footer>
  </div>
</div>
</body></html>"##
    )
}

pub(super) struct ConsoleEntry {
    pub id: i64,
    pub ip: std::net::IpAddr,
    pub at: i64,
    pub success: bool,
}

pub(super) fn activity(
    csrf: &str,
    locks: bool,
    peer: std::net::IpAddr,
    rows: &[ConsoleEntry],
    message: &str,
) -> String {
    const LIMIT: usize = 100;
    let (path, title, heading, empty) = if locks {
        (
            "/locks",
            "Security",
            "Automatic sign-in locks",
            "No automatic locks on this page.",
        )
    } else {
        (
            "/logs",
            "Logs",
            "Sign-in history",
            "No sign-in attempts on this page.",
        )
    };
    let hidden = hidden(csrf);
    let mut html = String::new();
    if !message.is_empty() {
        write!(
            html,
            r#"<div class="alert alert-info d-block text-break" role="status">{}</div>"#,
            escape(message)
        )
        .unwrap();
    }
    write!(html, r#"<section class="card">
  <div class="card-header flex-wrap gap-2">
    <h2 class="card-title">{heading}</h2>
    <a class="btn btn-sm ms-auto" href="{path}">Show latest</a>
  </div>
  <div class="card-body">
    <p class="mb-1">Management console only. Your current IP address is <code>{peer}</code>.</p>
    <p class="text-secondary mb-0">Host and stream access is managed separately. Times use your browser’s time zone.</p>"#).unwrap();
    if locks {
        html.push_str(r#"<p class="mt-2 mb-0">Five failed attempts lock an address until you unlock it. Each unlock requires a fresh one-time code.</p>
    <details class="mt-2"><summary>Generate a one-time code</summary>
      <p class="mt-2">Run this command on the Docker host. The code expires after 10 minutes.</p>
      <pre class="mb-0"><code>docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml exec -T --user 110:110 angie /usr/local/bin/ysnp-management token</code></pre>
    </details>"#);
    }
    if rows.is_empty() {
        write!(
            html,
            r#"<p class="mt-3 mb-0" role="status">{empty}</p></div></section>"#
        )
        .unwrap();
        return administration(title, &hidden, path, &html);
    }
    let last = if locks {
        r#"<th scope="col" data-no-sort>Action</th>"#
    } else {
        ""
    };
    write!(html, r#"<label class="form-label mt-3" for="activity-filter">Filter this page</label>
    <input id="activity-filter" type="search" class="form-control" placeholder="Search by IP address, time or status" data-filter>
  </div>
  <div class="table-responsive">
    <table class="table table-vcenter card-table" aria-label="{heading}" data-list="{path}" data-sort-by="0" data-descending>
      <thead><tr><th scope="col">Time</th><th scope="col">IP address</th><th scope="col">Status</th>{last}</tr></thead>
      <tbody>"#).unwrap();
    for row in rows.iter().take(LIMIT) {
        let ConsoleEntry {
            id,
            ip,
            at,
            success,
        } = row;
        let (color, label) = if locks {
            ("orange", "Locked")
        } else if *success {
            ("green", "Successful")
        } else {
            ("red", "Failed")
        };
        write!(
            html,
            r#"<tr data-row>
          <td><time data-time="{at}">{at}</time></td>
          <td><bdi>{ip}</bdi></td>
          <td><span class="badge bg-{color}-lt">{label}</span></td>"#
        )
        .unwrap();
        if locks {
            write!(html, r#"<td><form method="post" action="/locks" class="d-flex align-items-center gap-2">
            {hidden}<input type="hidden" name="lock_id" value="{id}">
            <label class="visually-hidden" for="confirm-lock-{id}">One-time code to unlock {ip}</label>
            <input id="confirm-lock-{id}" class="form-control form-control-sm" type="password" name="confirm" required placeholder="One-time code" autocomplete="off" spellcheck="false">
            <button type="submit" class="btn btn-sm btn-warning" aria-label="Unlock {ip}">Unlock</button>
          </form></td>"#).unwrap();
        }
        html.push_str("</tr>");
    }
    html.push_str("</tbody></table></div>");
    if rows.len() > LIMIT {
        let before = rows[LIMIT - 1].id;
        write!(html, r#"<div class="card-footer"><a class="btn" rel="next" href="{path}?before={before}">Load older entries</a></div>"#).unwrap();
    }
    html.push_str("</section>");
    administration(title, &hidden, path, &html)
}

fn revision(id: Option<&str>, fallback: &str) -> String {
    match id {
        Some(sha) => format!("<code>{}</code>", escape(sha)),
        None => fallback.to_owned(),
    }
}

pub(super) fn emergency_update(title: &str, component: &str) -> String {
    format!(
        r#"<div class="d-flex flex-wrap align-items-center gap-2 mb-3">
<h2 class="card-title text-danger mb-0">{}</h2>
<span class="badge bg-danger text-white">Emergency Update</span>
</div>
<div class="alert alert-danger d-block" role="note">
<strong>Back up all data before applying this update.</strong>
<p class="my-1">Use this option only for a critical security vulnerability in {} when a patch is available and you are waiting for a new Docker image.</p>
<p class="mb-0"><strong>This fix is temporary.</strong> On the Docker host, build or pull the patched image as soon as it is available and recreate the container. A restart alone is not enough.</p>
</div>"#,
        escape(title),
        escape(component)
    )
}

pub(super) fn usable_channel(status: &str) -> bool {
    serde_json::from_str::<Status>(status).is_ok_and(|s| !matches!(s.channel, Channel::Retired))
}

fn controls(hidden: &str, state: Status) -> String {
    let disabled = if matches!(state.channel, Channel::Retired) {
        " disabled"
    } else {
        ""
    };
    let (active, tag, label) = match state.channel {
        Channel::Release => ("release", String::new(), "Release".to_owned()),
        Channel::Prerelease => ("prerelease", String::new(), "Prerelease".to_owned()),
        Channel::Retired => (
            "release",
            String::new(),
            "Save a new release channel first".to_owned(),
        ),
        Channel::Custom(raw) => {
            let tag = escape(&raw);
            let name = format!("Custom Release · {tag}");
            ("custom", tag, name)
        }
    };
    let next = revision(state.selected.as_deref(), "Bundled application");
    let previous = revision(state.previous.as_deref(), "No previous selection");
    let mut choices = String::new();
    for (value, name) in [
        ("release", "Release"),
        ("prerelease", "Prerelease"),
        ("custom", "Custom Release"),
    ] {
        let selected = if active == value { " selected" } else { "" };
        write!(
            choices,
            r#"<option value="{value}"{selected}>{name}</option>"#
        )
        .unwrap();
    }
    let notice = emergency_update("Signed application updates", "the application");
    format!(
        r#"<section class="card">
  <div class="card-body">
    {notice}
    <form method="post" action="/updates" class="mb-3">
      {hidden}<button class="btn btn-sm" type="submit" name="action" value="check"{disabled}>Check for updates</button>
    </form>
    <dl class="row mb-0">
      <dt class="col-4">Saved channel</dt><dd class="col-8 text-break">{label}</dd>
      <dt class="col-4">Selected for next restart</dt><dd class="col-8 text-break">{next}</dd>
      <dt class="col-4">Previous selection</dt><dd class="col-8 text-break">{previous}</dd>
    </dl>
    <details class="mt-2">
      <summary>Generate a one-time code</summary>
      <p class="mt-2 mb-1">On the Docker host, generate a fresh code for each channel change or staged update. It expires after 10 minutes.</p>
      <pre class="mt-2 mb-0"><code>docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml exec -T --user 110:110 angie /usr/local/bin/ysnp-management token</code></pre>
    </details>
  </div>
</section>
<section class="card mt-3" id="channel">
  <div class="card-header"><h2 class="card-title" id="channel-title">Update channel</h2></div>
  <form method="post" action="/updates" class="card-body">
    {hidden}
    <fieldset class="border-0 p-0 m-0" aria-labelledby="channel-title">
      <label for="update-source" class="form-label">Update source</label>
      <select class="form-select" name="channel" id="update-source" required>{choices}</select>
      <div class="mt-2" id="release-tag">
      <label class="form-label mt-2" for="update-tag">Published release tag</label>
      <input id="update-tag" class="form-control" type="text" name="tag" value="{tag}" placeholder="v1.2.3" maxlength="128" spellcheck="false" autocomplete="off" aria-describedby="tag-hint">
      <p class="form-hint mb-2" id="tag-hint">Required only for Custom Release. Save the channel before checking for updates.</p>
      </div>
    </fieldset>
    <div class="row align-items-end g-2 mt-1">
      <div class="col-sm">
        <label class="form-label" for="confirm-channel">One-time code for channel change</label>
        <input id="confirm-channel" class="form-control" type="password" name="confirm" required autocomplete="off" spellcheck="false">
      </div>
      <div class="col-sm-auto"><button type="submit" class="btn btn-primary w-100" name="action" value="channel">Save channel</button></div>
    </div>
  </form>
</section>
<section class="card mt-3" id="stage">
  <div class="card-header"><h2 class="card-title">Stage a signed update</h2></div>
  <form method="post" action="/updates" class="card-body">
    {hidden}
    <p>Download and verify the prebuilt application from <strong class="text-break">{label}</strong>. The selected version takes effect on the next container restart. Staging never restarts the container automatically.</p>
    <div class="row align-items-end g-2 mt-1">
      <div class="col-sm">
        <label class="form-label" for="confirm-stage">One-time code for staging</label>
        <input id="confirm-stage" class="form-control" type="password" name="confirm" required autocomplete="off" spellcheck="false">
      </div>
      <div class="col-sm-auto"><button type="submit" class="btn btn-danger w-100" name="action" value="stage"{disabled}>Stage update</button></div>
    </div>
  </form>
</section>"#
    )
}

pub(super) fn page(csrf: &str, status: &str, message: &str) -> String {
    let hidden = hidden(csrf);
    let mut content = String::new();
    if !message.is_empty() {
        write!(
            content,
            r#"<div class="alert alert-info d-block text-break" role="status">{}</div>"#,
            escape(message)
        )
        .unwrap();
    }
    match serde_json::from_str::<Status>(status) {
        Ok(state) => content.push_str(&controls(&hidden, state)),
        Err(_) => content.push_str(r#"<div class="alert alert-warning d-block" role="status"><strong>Update status unavailable</strong><div>Reload the page to try again.</div></div>"#),
    };
    administration("Application updates", &hidden, "/updates", &content)
}

pub(super) fn compatibility(csrf: &str, data: &str) -> String {
    let details = if data.trim().is_empty() {
        r#"<div class="alert alert-warning" role="status">Migration check unavailable.</div>"#
            .to_owned()
    } else {
        format!(
            r#"<section class="card">
  <div class="card-header"><h2 class="card-title">Host and stream compatibility</h2></div>
  <div class="card-body"><pre class="mb-0" tabindex="0" aria-label="Migration report">{}</pre></div>
</section>"#,
            escape(data)
        )
    };
    administration("Migration check", &hidden(csrf), "/compatibility", &details)
}

// Only deserialize and render the selected inventory fields. In particular,
// unknown record attributes and error messages never reach the HTML.
#[derive(Deserialize)]
struct Inventory {
    counts: Counts,
    hosts: Vec<Host>,
    streams: Vec<Stream>,
    #[serde(default)]
    certificates: Vec<Certificate>,
    earliest_expiry: Option<u64>,
    earliest_renewal: Option<u64>,
}

#[derive(Deserialize)]
struct Certificate {
    id: u64,
    source: String,
    status: String,
    domains: Vec<String>,
    deferred: bool,
    expires_at: Option<u64>,
    renew_at: Option<u64>,
}

#[derive(Deserialize)]
struct Counts {
    hosts: u64,
    streams: u64,
    active: Option<u64>,
    locks: Option<u64>,
    lists: u64,
    users: u64,
    members: u64,
    certificates: u64,
}

#[derive(Deserialize)]
struct Host {
    id: u64,
    domains: Vec<String>,
    enabled: bool,
    kind: String,
    buffering: Option<bool>,
    login: Option<String>,
    #[serde(default)]
    maintenance: bool,
}

#[derive(Deserialize)]
struct Stream {
    id: u64,
    port: u16,
    tcp: bool,
    udp: bool,
    enabled: bool,
    login: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoMount {}

fn enabled(value: bool) -> &'static str {
    if value {
        r#"<span class="badge bg-green-lt">Enabled</span>"#
    } else {
        r#"<span class="badge bg-secondary-lt">Disabled</span>"#
    }
}

fn authentication(method: Option<&str>) -> &'static str {
    match method {
        Some("none") => "No authentication",
        Some("basic") => "Basic authentication",
        Some("gui") => "GUI login",
        Some("gui_totp") => "GUI login + TOTP",
        Some("totp") => "TOTP only",
        _ => "Unknown",
    }
}

fn table(html: &mut String, title: &str, columns: &[&str], shown: usize, total: u64) {
    write!(
        html,
        r#"<section class="card mb-3">
  <div class="card-header">
    <h2 class="card-title">{title}</h2>
    <span class="ms-auto text-secondary small">Showing {shown} of {total}</span>
  </div>"#
    )
    .unwrap();
    if shown == 0 {
        html.push_str(r#"<div class="empty py-5"><h3>No records to display</h3></div></section>"#);
        return;
    }
    let (list, sort) = match title {
        "Hosts" => ("hosts", 2),
        "Certificates" => ("certificates", 4),
        _ => ("streams", 1),
    };
    write!(
        html,
        r#"<div class="table-responsive">
    <table aria-label="{title}" data-list="/{list}" data-sort-by="{sort}" class="table table-vcenter card-table">
      <thead><tr><th scope="col" class="record-id">ID</th>"#
    )
    .unwrap();
    for column in columns {
        write!(html, r#"<th scope="col">{column}</th>"#).unwrap();
    }
    html.push_str("</tr></thead><tbody>");
}

pub(super) fn live_monitoring(html: &mut String) {
    html.push_str(
        r#"<section id="live-monitoring" class="mt-4" aria-labelledby="live-heading">
  <div class="d-flex align-items-center gap-2 flex-wrap mb-2">
    <h2 class="h2 m-0" id="live-heading">Live monitoring</h2>
    <span class="badge bg-secondary-lt" id="monitor-state" role="status">Connecting…</span>
    <span class="ms-auto text-secondary small" id="monitor-updated"></span>
  </div>
  <p class="text-secondary" id="monitor-detail">Reading the private Angie status endpoint.</p>
  <div id="monitor-sample" hidden>
  <div class="row row-cards">"#,
    );
    for (field, label, color) in [
        ("requests", "Requests per second", "blue"),
        ("sent", "Outbound traffic per second", "teal"),
    ] {
        write!(html, r#"<div class="col-md-6" data-native><div class="card"><div class="card-body">
          <div class="subheader">{label}</div><div class="h1 mt-2" data-rate="{field}">—</div>
          <svg class="text-{color}" viewBox="0 0 360 64" width="100%" height="64" preserveAspectRatio="none" role="img" aria-label="{label} over the last minute">
            <path d="M0 4H360 M0 32H360 M0 60H360" stroke="currentColor" opacity=".15"/>
            <polyline data-chart="{field}" points="" fill="none" stroke="currentColor" stroke-width="2" vector-effect="non-scaling-stroke"/>
          </svg>
          <div class="d-flex justify-content-between small text-secondary"><span>60 seconds ago</span><span>Now</span></div>
        </div></div></div>"#).unwrap();
    }
    let cards: &[(&str, &[(&str, &str)])] = &[
        (
            "Connections",
            &[
                ("active", "Active"),
                ("reading", "Reading"),
                ("writing", "Writing"),
                ("waiting", "Idle"),
            ],
        ),
        (
            "Service traffic",
            &[
                ("requests", "Requests"),
                ("processing", "In progress"),
                ("received", "Received"),
                ("sent", "Sent"),
            ],
        ),
        (
            "Requests by protocol",
            &[
                ("http", "HTTP"),
                ("https", "HTTPS"),
                ("http2", "HTTP/2"),
                ("http3", "HTTP/3"),
            ],
        ),
        (
            "Request latency",
            &[
                ("request_ms", "Mean"),
                ("request_p95", "95th percentile"),
                ("upstream_ms", "Upstream mean"),
            ],
        ),
        (
            "Open connections",
            &[
                ("websocket", "WebSockets"),
                ("stream", "Other long-lived HTTP"),
            ],
        ),
        (
            "Errors",
            &[
                ("client_errors", "Client errors (4xx)"),
                ("server_errors", "Server errors (5xx)"),
                ("discarded", "Discarded"),
                ("failures", "Upstream failures"),
            ],
        ),
        (
            "TLS handshakes",
            &[
                ("handshaked", "Completed"),
                ("reuses", "Reused sessions"),
                ("failed", "Failed"),
                ("timedout", "Timed out"),
            ],
        ),
        (
            "Shared memory",
            &[("used", "Pages in use"), ("free", "Pages free")],
        ),
    ];
    for (index, (heading, fields)) in cards.iter().enumerate() {
        let attr = if index == 0 { "" } else { " data-native" };
        write!(
            html,
            r#"<div class="col-md-6 col-xl-3"{attr}><div class="card h-100"><div class="card-body">
          <h3 class="card-title">{heading}</h3><dl class="mb-0">"#
        )
        .unwrap();
        for &(key, label) in *fields {
            write!(html, r#"<div class="d-flex justify-content-between gap-2 py-1"><dt class="text-secondary fw-normal">{label}</dt><dd class="fw-semibold mb-0" data-metric="{key}">—</dd></div>"#).unwrap();
        }
        html.push_str("</dl></div></div></div>");
    }
    html.push_str(r#"</div>
    <p class="text-secondary small mt-3" data-native>Counters cover the current Angie runtime. Latency excludes successful upgrades and recognized long-lived streams. Charts collect samples while this tab is visible.</p>
  </div>
  <noscript>Enable JavaScript to display live monitoring.</noscript>
</section>"#);
}

fn deadline(at: Option<u64>, now: u64, warning: &str) -> String {
    let Some(t) = at.filter(|n| (1..=253_402_300_799).contains(n)) else {
        return "—".into();
    };
    let mut stamp = format!(r#"<time data-time="{t}">{t}</time>"#);
    if t <= now {
        write!(stamp, r#" <span class="badge bg-red-lt">{warning}</span>"#).unwrap();
    }
    stamp
}

fn certificate_summary(data: &Inventory, now: u64) -> String {
    let total = data.counts.certificates;
    let expiry = deadline(data.earliest_expiry, now, "Expired");
    let renewal = deadline(data.earliest_renewal, now, "Renewal due");
    format!(
        r#"<section class="card mb-3">
  <div class="card-header"><h2 class="card-title"><a href="/certificates">TLS certificates</a></h2>
    <span class="ms-auto text-secondary">{total} saved</span></div>
  <div class="card-body">
    <dl class="row mb-0"><dt class="col-md-4">Earliest expiry</dt><dd class="col-md-8">{expiry}</dd>
    <dt class="col-md-4">Earliest renewal</dt><dd class="col-md-8">{renewal}</dd></dl>
    <p class="text-secondary mb-0">Dates cover saved certificates with ready, pending or error status. This preview does not renew certificates.</p>
  </div>
</section>"#
    )
}

fn certificate_list(data: &Inventory, now: u64) -> String {
    let mut html = String::from(
        r#"<div class="alert alert-info d-block"><strong>Read-only preview.</strong> Saved metadata does not verify the live certificate. Imported certificates need manual replacement. Times use your browser’s time zone. Up to 100 records are shown. Some aliases may be omitted.</div>"#,
    );
    html.push_str(&certificate_summary(data, now));
    if !data.certificates.is_empty() {
        html.push_str(r#"<div class="mb-3"><input class="form-control" data-filter placeholder="Filter certificates" type="search" aria-label="Filter certificates"></div>"#);
    }
    table(
        &mut html,
        "Certificates",
        &[
            "Domains",
            "Source",
            "Saved status",
            "Expires",
            "Renewal due",
        ],
        data.certificates.len().min(100),
        data.counts.certificates,
    );
    for row in data.certificates.iter().take(100) {
        let source = match row.source.as_str() {
            "self_signed" => "Self-signed",
            "internal" => "Internal CA",
            "acme" => "Let's Encrypt",
            "import" => "Imported PEM",
            _ => "Unknown",
        };
        let (status, color) = match row.status.as_str() {
            "revoked" => ("Revoked", "secondary"),
            "revoking" => ("Revoking", "orange"),
            "revoke_failed" => ("Revocation failed", "red"),
            "awaiting_upload" => ("Awaiting upload", "orange"),
            _ if row.deferred => ("Queued", "orange"),
            "error" => ("Error", "red"),
            "pending" => ("Pending", "orange"),
            "ready" if row.expires_at.is_some_and(|t| t <= now) => ("Expired", "red"),
            "ready" => ("Ready", "green"),
            _ => ("Unknown", "secondary"),
        };
        let expiry = deadline(row.expires_at, now, "Expired");
        let renewal = if row.source == "import" {
            "Manual replacement".into()
        } else {
            deadline(row.renew_at, now, "Renewal due")
        };
        write!(html, r#"<tr data-row><th class="record-id" scope="row">{}</th><td class="text-wrap text-break">"#, row.id).unwrap();
        if row.domains.is_empty() {
            html.push_str("—");
        }
        for domain in row.domains.iter().take(16) {
            write!(html, "<div><bdi>{}</bdi></div>", escape(domain)).unwrap();
        }
        write!(html,r#"</td><td>{source}</td><td><span class="badge bg-{color}-lt">{status}</span></td><td>{expiry}</td><td>{renewal}</td></tr>"#).unwrap();
    }
    if !data.certificates.is_empty() {
        html.push_str("</tbody></table></div></section>");
    }
    html
}

fn dashboard(data: &Inventory, now: u64) -> String {
    let counts = &data.counts;
    let mut html =
        String::from(r#"<section class="row row-cards mb-4" aria-label="Record counts">"#);
    for (label, count, color, url) in [
        ("Hosts", Some(counts.hosts), "blue", Some("/hosts")),
        ("Streams", Some(counts.streams), "azure", Some("/streams")),
        ("Active services", counts.active, "teal", None),
        ("Sign-in locks", counts.locks, "orange", None),
    ] {
        let value = count.map_or_else(|| "—".to_owned(), |v| v.to_string());
        html.push_str(r#"<div class="col-6 col-xl-3">"#);
        if let Some(url) = url {
            write!(html, r#"<a class="card card-link" href="{url}">"#).unwrap();
        } else {
            html.push_str(r#"<div class="card">"#);
        }
        write!(html, r#"<div class="card-body">
  <div class="d-flex align-items-center gap-2"><span class="status-dot bg-{color}"></span><span class="subheader">{label}</span></div>
  <div class="h1 mt-2 mb-0">{value}</div>
</div>"#).unwrap();
        html.push_str(if url.is_some() {
            "</a></div>"
        } else {
            "</div></div>"
        });
    }
    html.push_str(r#"</section>
<div class="alert alert-info d-block"><strong>Read-only preview.</strong> These counts come from the saved snapshot. Active services are enabled hosts and streams. Sign-in locks count saved block rules, excluding whitelist entries. Live traffic and new sign-in attempts are outside this snapshot.</div>
<p class="text-secondary">Open <a href="/compatibility">Migration check</a> to see which saved services can run on container loopback.</p>"#);
    if counts.certificates > 0 {
        html.push_str(&certificate_summary(data, now));
    }
    live_monitoring(&mut html);
    html
}

fn records(data: Inventory, path: &str) -> String {
    const LIMIT: usize = 100;
    if matches!(path, "/" | "/certificates") {
        // The snapshot is cached across page loads. Re-evaluate the UTC
        // warning boundaries at display time without another database read.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        return if path == "/" {
            dashboard(&data, now)
        } else {
            certificate_list(&data, now)
        };
    }
    let counts = data.counts;
    let mut html = String::from(
        r#"<div class="alert alert-info d-block"><strong>Read-only preview.</strong> Optional routing is restricted to container loopback. The saved state can differ from the routes in use. Each list shows up to 100 records. Private destinations, source paths and some aliases are omitted.</div>"#,
    );
    if path == "/inventory" {
        html.push_str(r#"<section aria-label="Record counts" class="row row-cards mb-3">"#);
        for (label, count, color) in [
            ("Hosts", counts.hosts, "blue"),
            ("Streams", counts.streams, "azure"),
            ("Access lists", counts.lists, "teal"),
            ("Users", counts.users, "purple"),
            ("Members", counts.members, "indigo"),
            ("Certificates", counts.certificates, "orange"),
        ] {
            write!(html, r#"<div class="col-6 col-md-4 col-xl-2"><div class="card"><div class="card-body">
  <div class="d-flex align-items-center gap-2"><span class="status-dot bg-{color}"></span><span class="subheader">{label}</span></div>
  <div class="h1 mt-2 mb-0">{count}</div>
</div></div></div>"#).unwrap();
        }
        html.push_str("</section>");
    }
    if !data.hosts.is_empty() || !data.streams.is_empty() {
        html.push_str(r#"<div class="mb-3"><input class="form-control" data-filter placeholder="Filter records" type="search" aria-label="Filter records"></div>"#);
    }
    if path != "/streams" {
        table(
            &mut html,
            "Hosts",
            &[
                "Saved state",
                "Domains / Sources",
                "Host type",
                "Authentication",
                "Request buffering",
            ],
            data.hosts.len().min(LIMIT),
            counts.hosts,
        );
        for row in data.hosts.iter().take(LIMIT) {
            let kind = match row.kind.as_str() {
                "proxy" => "Proxy host",
                "redirect" => "Redirection",
                "dead" => "404 host",
                "management" => "Management console",
                _ => "Unknown",
            };
            let buffering = match (row.kind.as_str(), row.buffering) {
                ("proxy", Some(true)) => "On",
                ("proxy", Some(false)) => "Off",
                ("proxy", None) => "Inherited",
                _ => "—",
            };
            let maintenance = if row.enabled && row.kind == "proxy" && row.maintenance {
                r#" <span class="badge bg-yellow-lt">Maintenance</span>"#
            } else {
                ""
            };
            write!(html, r#"<tr data-row><th class="record-id" scope="row">{}</th><td>{}{maintenance}</td><td class="text-secondary text-wrap text-break">"#, row.id, enabled(row.enabled)).unwrap();
            if row.domains.is_empty() {
                html.push_str("—");
            }
            for domain in &row.domains {
                write!(html, "<div><bdi>{}</bdi></div>", escape(domain)).unwrap();
            }
            write!(
                html,
                "</td><td>{kind}</td><td>{}</td><td>{buffering}</td></tr>",
                authentication(row.login.as_deref())
            )
            .unwrap();
        }
        if !data.hosts.is_empty() {
            html.push_str("</tbody></table></div></section>");
        }
    }
    if path != "/hosts" {
        table(
            &mut html,
            "Streams",
            &[
                "Incoming port",
                "Protocols",
                "Authentication",
                "Saved state",
            ],
            data.streams.len().min(LIMIT),
            counts.streams,
        );
        for row in data.streams.iter().take(LIMIT) {
            let protocols = match (row.tcp, row.udp) {
                (true, true) => "TCP / UDP",
                (true, false) => "TCP",
                (false, true) => "UDP",
                (false, false) => "None",
            };
            write!(html, r#"<tr data-row><th class="record-id" scope="row">{}</th><td>{}</td><td>{protocols}</td><td>{}</td><td>{}</td></tr>"#, row.id, row.port, authentication(row.login.as_deref()), enabled(row.enabled)).unwrap();
        }
        if !data.streams.is_empty() {
            html.push_str("</tbody></table></div></section>");
        }
    }
    html
}

pub(super) fn inventory(csrf: &str, data: &str) -> String {
    overview(csrf, "/inventory", data)
}

pub(super) fn overview(csrf: &str, path: &str, data: &str) -> String {
    let title = match path {
        "/hosts" => "Hosts",
        "/streams" => "Streams",
        "/certificates" => "Certificates",
        "/inventory" => "Inventory",
        "/" => "Overview",
        _ => return String::new(),
    };
    let data = if data.len() <= 96 * 1024 && data.trim_start().starts_with('{') {
        data
    } else {
        ""
    };
    let details = match serde_json::from_str::<Inventory>(data) {
        Ok(data) => records(data, path),
        Err(_) if serde_json::from_str::<NoMount>(data).is_ok() =>
            r#"<section class="card"><div class="empty py-5"><h2 class="empty-title">No data mounted</h2><p class="empty-subtitle text-secondary">Mount a read-only copy of the test data directory with its matching master key to inspect saved settings.</p></div></section>"#.to_owned(),
        Err(_) => r#"<div class="alert alert-warning d-block" role="status"><strong>Inventory unavailable</strong><div>No data could be read.</div></div>"#.to_owned(),
    };
    administration(title, &hidden(csrf), path, &details)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn assert_admin_assets(html: &str) {
        let mut rest = html.to_owned();
        for element in [
            r#"<img src="/_gate/mark.svg" width="44" height="44" alt="">"#,
            r#"<script src="/_gate/tabler.min.js" defer></script>"#,
            r#"<script src="/_gate/gate.js" defer></script>"#,
            r#"<script src="/_gate/diagnostics.js" defer></script>"#,
            r#"<script src="/_gate/forms.js" defer></script>"#,
            r#"<script src="/_gate/choices.js" defer></script>"#,
            r#"<script src="/login/auth.js" defer></script>"#,
        ] {
            assert_eq!(rest.matches(element).count(), 1);
            rest = rest.replace(element, "");
        }
        for item in [
            "<img", "<script", "<style", "style=", "onclick=", "https://", "http://",
        ] {
            assert!(!rest.contains(item), "{item}");
        }
        for item in [
            r#"href="/_gate/icon.svg""#,
            r#"href="/_gate/tabler.min.css""#,
            r#"href="/_gate/gate.css""#,
            r#"href="/_gate/choices.css""#,
            r#"id="theme""#,
            r#"class="navbar navbar-vertical navbar-expand-lg""#,
            r#"href="/""#,
            r#"href="/hosts""#,
            r#"href="/streams""#,
            r#"href="/certificates""#,
            r#"href="/inventory""#,
            r#"href="/updates""#,
            r#"href="/compatibility""#,
        ] {
            assert!(html.contains(item), "{item}");
        }
        assert_eq!(html.matches(r#"aria-current="page""#).count(), 1);
    }

    #[test]
    fn report_shares_the_console_and_escapes_all_diagnostics() {
        let html = compatibility(r#"a"b"#, "Host #11\n</pre><script>1</script><img src=x>");
        assert_admin_assets(&html);
        assert!(
            html.contains("Host #11\n&lt;/pre&gt;&lt;script&gt;1&lt;/script&gt;&lt;img src=x&gt;")
        );
        assert!(
            html.contains(r#"class="nav-link selected" aria-current="page" href="/compatibility""#)
        );
        assert_eq!(html.matches("<form ").count(), 1);
        assert!(html.contains(r#"action="/logout""#));
        assert!(html.contains(r#"value="a&quot;b""#));
        assert!(compatibility("csrf", "").contains("Migration check unavailable"));
    }

    #[test]
    fn workspace_uses_snapshot_totals_and_only_the_selected_service_table() {
        let data = json!({
            "counts":{"hosts":250,"streams":120,"active":317,"locks":8,"lists":3,"users":2,"members":4,"certificates":1},
            "hosts":[{"id":7,"kind":"proxy","domains":["app.test"],"enabled":true,"login":"gui_totp","maintenance":true,"name":"PRIVATE","password":"PRIVATE"}],
            "streams":[{"id":15,"port":4321,"udp":true,"tcp":true,"enabled":false,"login":"PRIVATE","target":"PRIVATE"}]
        }).to_string();
        for path in ["/", "/hosts", "/streams"] {
            let html = overview("csrf", path, &data);
            assert_admin_assets(&html);
            assert!(html.contains(&format!(r#"aria-current="page" href="{path}""#)));
            assert_eq!(html.matches("<form ").count(), 1);
            assert!(html.contains("Read-only preview."));
            assert!(!html.contains("PRIVATE"));
            assert_eq!(html.contains("app.test"), path == "/hosts");
            assert_eq!(html.contains("GUI login + TOTP"), path == "/hosts");
            assert_eq!(html.contains("Maintenance"), path == "/hosts");
            assert_eq!(html.contains("Showing 1 of 250"), path == "/hosts");
            assert_eq!(html.contains(">4321<"), path == "/streams");
            assert_eq!(html.contains("Showing 1 of 120"), path == "/streams");
            assert_eq!(html.contains("TCP / UDP"), path == "/streams");
            assert_eq!(html.contains(">Unknown<"), path == "/streams");
            for card in [
                "Active services",
                "Sign-in locks",
                ">317<",
                ">8<",
                ">120<",
                ">250<",
            ] {
                assert_eq!(html.contains(card), path == "/");
            }
            assert!(overview("csrf", path, "{}").contains("No data mounted"));
            assert!(!overview("csrf", path, "PRIVATE").contains("PRIVATE"));
        }
        assert!(overview("csrf", "/undesired", &data).is_empty());
    }

    #[test]
    fn certificates_are_read_only_and_recheck_dates_after_cached_reads() {
        let payload = json!({
            "counts":{"hosts":0,"streams":0,"lists":0,"members":0,"users":1,"certificates":4},
            "earliest_expiry": 200, "earliest_renewal": 100,
            "hosts":[],"streams":[],
            "certificates":[
                {"id":1,"domains":["a.test","*.test","<img>"],"source":"acme","deferred":true,"expires_at":200,"renew_at":100,"status":"ready","private_key":"PRIVATE"},
                {"id":2,"domains":[],"source":"import","deferred":false,"expires_at":210,"status":"ready","name":"PRIVATE","path":"PRIVATE"},
                {"id":3,"domains":[],"source":"self_signed","deferred":false,"status":"revoked","error":"PRIVATE"},
                {"id":4,"domains":[],"source":"PRIVATE","deferred":false,"status":"PRIVATE"}
            ]
        });
        let html = overview("key", "/certificates", &payload.to_string());
        assert_admin_assets(&html);
        for expected in [
            r#"aria-current="page" href="/certificates""#,
            "Showing 4 of 4",
            "Let's Encrypt",
            "Queued",
            "Imported PEM",
            "Manual replacement",
            "Revoked",
            "&lt;img&gt;",
            "Unknown",
            r#"<time data-time="210">"#,
        ] {
            assert!(html.contains(expected), "{expected}");
        }
        assert!(!html.contains("PRIVATE"));
        assert_eq!(html.matches("<form ").count(), 1);
        assert!(html.contains(r#"action="/logout""#));
        let data: Inventory = serde_json::from_value(payload).unwrap();
        let before = dashboard(&data, 99);
        assert!(!before.contains("Renewal due") && !before.contains("Expired"));
        let due = dashboard(&data, 100);
        assert!(due.contains("Renewal due") && !due.contains("Expired"));
        let expired = dashboard(&data, 200);
        assert!(expired.contains("Expired") && !expired.contains("a.test"));
        assert!(!overview("key", "/certificates", "{}").contains("Renewal due"));
    }

    #[test]
    fn inventory_renders_saved_settings_without_credentials() {
        let data = json!({
            "counts":{"hosts":5,"streams":1,"lists":3,"users":2,"members":4,"certificates":1},
            "hosts":[
                {"id":5,"kind":"proxy","domains":["app.example","<img src=x>"],"enabled":true,"buffering":false,"password":"DO_NOT_SHOW"},
                {"id":6,"kind":"proxy","domains":[],"enabled":false,"buffering":true},
                {"id":7,"kind":"proxy","domains":["a&b"],"enabled":true,"buffering":null},
                {"id":8,"kind":"<script>","domains":[],"enabled":false,"buffering":null}
            ],
            "streams":[{"id":10,"port":4321,"udp":true,"tcp":true,"enabled":false,"token":"DO_NOT_SHOW"}],
            "key":"DO_NOT_SHOW"
        });
        let html = inventory(r#"a"b"#, &data.to_string());
        for text in [
            "Showing 4 of 5",
            "Showing 1 of 1",
            "Optional routing",
            "Request buffering",
            ">On<",
            ">Off<",
            ">Inherited<",
            "TCP / UDP",
            ">4321<",
            "&lt;img src=x&gt;",
            "a&amp;b",
            r#"href="/updates""#,
            r#"action="/logout""#,
            r#"value="a&quot;b""#,
        ] {
            assert!(html.contains(text), "missing {text}");
        }
        assert_eq!(html.matches("<form ").count(), 1);
        assert_admin_assets(&html);
        assert!(!html.contains("DO_NOT_SHOW"));
        assert!(page("csrf", "{}", "").contains(r#"href="/inventory""#));
    }

    #[test]
    fn inventory_handles_empty_and_invalid_input_privately() {
        assert!(inventory("csrf", " {} ").contains("No data mounted"));
        for raw in [
            "invalid DO_NOT_SHOW",
            r#"{"error":"DO_NOT_SHOW"}"#,
            "null",
            "[]",
            r#"{"counts": {}}"#,
        ] {
            let html = inventory("csrf", raw);
            assert!(html.contains("No data could be read."));
            assert!(!html.contains("DO_NOT_SHOW"));
        }
    }

    #[test]
    fn inventory_caps_host_and_stream_rows() {
        let hosts: Vec<_> = (1..=101)
            .map(|id| json!({"id":id,"kind":"proxy","domains":[],"enabled":true,"buffering":null}))
            .collect();
        let streams: Vec<_> = (1..=101)
            .map(|id| json!({"id":id,"port":id,"tcp":true,"udp":false,"enabled":false}))
            .collect();
        let html=inventory("csrf",&json!({
            "counts":{"hosts":101,"streams":101,"lists":0,"users":0,"members":0,"certificates":0},
            "hosts":hosts, "streams":streams
        }).to_string());
        assert_eq!(html.matches(r#"scope="row""#).count(), 200);
        assert_eq!(html.matches("Showing 100 of 101").count(), 2);
    }

    #[test]
    fn console_activity_separates_unlocks_and_limits_history() {
        let peer = std::net::IpAddr::from([192, 0, 2, 1]);
        let rows: Vec<_> = (1..=101)
            .rev()
            .map(|id| ConsoleEntry {
                id,
                ip: peer,
                at: 1_700_000_000 + id,
                success: id % 2 == 0,
            })
            .collect();
        for (locks, path) in [(true, "/locks"), (false, "/logs")] {
            let html = activity("a\"b", locks, peer, &rows, "<script>");
            assert!(html.contains("&lt;script&gt;"));
            assert!(html.contains(r#"href="/locks""#) && html.contains(r#"href="/logs""#));
            assert!(html.contains(&format!(r#"href="{path}?before=2""#)));
            assert!(html.contains(&format!(r#"data-list="{path}""#)));
            assert!(html.contains("data-filter") && html.contains("data-sort-by"));
            assert_eq!(html.matches("<tr data-row>").count(), 100);
            assert_eq!(html.matches("<time data-time=").count(), 100);
            assert!(!html.contains("1700000001"));
            assert_eq!(
                html.matches(r#"action="/locks""#).count(),
                if locks { 100 } else { 0 }
            );
            assert_eq!(
                html.contains(">Successful<") && html.contains(">Failed<"),
                !locks
            );
            for form in html.split(r#"<form method="post" action="/locks""#).skip(1) {
                let body = form.split_once("</form>").unwrap().0;
                assert!(body.contains(r#"name="_csrf" value="a&quot;b""#));
                assert!(body.contains(r#"name="lock_id""#));
                assert!(body.contains(r#"name="confirm" required"#));
                assert_eq!(body.matches("name=").count(), 3);
            }
            assert!(!activity("csrf", locks, peer, &rows[..100], "").contains("?before="));
            assert!(!activity("csrf", locks, peer, &[], "").contains("data-row"));
        }
    }

    #[test]
    fn login_is_neutral_and_never_renders_unsanitized_values() {
        let html = login("a\"b", "<img src=x> & 'error'");
        assert!(html.contains(r#"method="post" action="/login""#));
        assert!(html.contains(r#"href="/login/form.css""#));
        assert!(html.contains(r#"<script src="/login/auth.js" defer></script>"#));
        assert!(html.contains(r#"action="/login" data-login"#));
        assert!(html.contains(r#"class="page page-center""#));
        assert!(!html.contains("/_gate/"));
        assert!(html.contains(r#"name="_csrf" value="a&quot;b""#));
        assert!(html.contains(r#"type="password" name="token""#));
        assert!(html.contains("&lt;img src=x&gt; &amp; &#39;error&#39;"));
        for text in [
            "ysnp",
            "YouShallNotPass",
            "angie",
            "<img",
            "<script>",
            "http://",
            "https://",
        ] {
            assert!(!html.contains(text));
        }
    }

    #[test]
    fn retired_channel_requires_a_new_selection_on_an_older_supervisor() {
        let status = r#"{"channel":"main","selected":null,"previous":null}"#;
        assert!(!usable_channel(status));
        let html = page("sample", status, "");
        assert!(html.contains(r#"<option value="release" selected>"#));
        assert!(!html.contains(r#"<option value="main""#));
        assert!(html.contains(r#"value="stage" disabled"#));
        assert!(html.contains(r#"value="check" disabled"#));
    }

    #[test]
    fn forms_use_separate_confirmations_for_changes() {
        for (channel, active) in [
            (json!("release"), "release"),
            (json!("prerelease"), "prerelease"),
            (json!({"custom":"v2.1.0-beta.3"}), "custom"),
        ] {
            let state =
                json!({"channel":channel, "selected":"a".repeat(40),"previous":"b".repeat(40)});
            let html = page("sample", &state.to_string(), "");
            assert!(usable_channel(&state.to_string()));
            assert!(!html.contains(r#"<option value="main""#));
            assert!(html.contains(&format!(r#"<option value="{active}" selected>"#)));
            assert_eq!(html.matches(" selected>").count(), 1);
            assert!(html.contains(&"a".repeat(40)) && html.contains(&"b".repeat(40)));
            assert_eq!(
                html.contains(r#"name="tag" value="v2.1.0-beta.3""#),
                active == "custom"
            );
            assert!(html.contains("Emergency Update"));
            assert!(html.contains("Back up all data"));
            assert!(html.contains("recreate the container"));
            assert_eq!(html.matches(r#"action="/updates""#).count(), 3);
            assert_eq!(html.matches(r#"action="/logout""#).count(), 1);
            let mut forms = 0;
            for part in html.split("<form ").skip(1) {
                let body = part.split_once("</form>").unwrap().0;
                forms += 1;
                assert!(body.contains(r#"method="post""#));
                assert!(body.contains(r#"name="_csrf" value="sample""#));
                let sensitive = body.contains(r#"name="action" value="channel""#)
                    || body.contains(r#"name="action" value="stage""#);
                assert_eq!(body.contains(r#"name="confirm" required"#), sensitive);
                if !body.contains(r#"name="action" value="channel""#) {
                    assert!(!body.contains(r#"name="tag""#) && !body.contains(r#"name="channel""#));
                }
            }
            assert_eq!(forms, 4);
            assert_admin_assets(&html);
        }
    }

    #[test]
    fn missing_status_never_offers_guessed_channel() {
        for state in ["", "{}", "null", r#"{"channel":"unknown"}"#] {
            let html = page("token", state, "");
            assert!(html.contains("Update status unavailable"));
            assert!(!html.contains(r#"action="/updates""#));
            assert!(html.contains(r#"action="/logout""#));
        }
        let html = page(
            "token",
            r#"{"channel":{"custom":"a\"<tag>"},"selected":null,"previous":null}"#,
            "<script>alert(1)</script>",
        );
        assert!(html.contains("a&quot;&lt;tag&gt;"));
        assert!(html.contains("Bundled application"));
        assert!(!html.contains("<script>") && !html.contains("<tag>"));
    }
}
