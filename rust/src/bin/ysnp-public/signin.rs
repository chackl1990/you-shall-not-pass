//! Public renders interactive sign-in and the first administrator setup.
//! All challenge material is issued by the private management authority.
use ysnp::{
    Result,
    console::{CSRF, LOGIN_CSRF, Page, cookie, response},
};
pub(super) fn render(page: Page) -> Result<String> {
    let status = if page.failed() {
        "403 Forbidden"
    } else {
        "200 OK"
    };
    match page {
        Page::Setup {
            csrf,
            form: token,
            failed,
            delay,
        } => {
            let mut headers = if failed {
                String::new()
            } else {
                cookie(LOGIN_CSRF, &csrf)
            };
            if let Some(wait) = delay {
                headers += &format!("Retry-After: {wait}\r\n");
            }
            Ok(response(status, &headers, &form(&csrf, &token, failed)))
        }
        Page::Login {
            csrf,
            form,
            verify,
            managed,
            remember,
            enrollment,
            failed,
            delay,
        } => {
            let operation = if verify { "/_gate/verify" } else { "/login" };
            let (heading, fields) = if verify {
                (
                    "Two-step verification",
                    r#"<label class="form-label" for="code">Authenticator code</label>
<input id="code" name="code" class="form-control mb-3" autocomplete="one-time-code" inputmode="numeric" maxlength="6" required spellcheck="false" data-secret disabled>"#,
                )
            } else {
                (
                    "Sign in",
                    r#"<label class="form-label" for="username">Username</label>
<input id="username" name="username" class="form-control mb-3" autocomplete="username" autocapitalize="none" required>
<label class="form-label" for="password">Password</label>
<input id="password" name="password" type="password" class="form-control mb-3" autocomplete="current-password" required data-secret disabled>"#,
                )
            };
            let (heading, fields) = if let Some((name, secret)) = &enrollment {
                let qr = ysnp::identity::enrollment_qr(name, secret, "Authenticator")?;
                (
                    "Set up your authenticator",
                    format!(
                        r#"<p>Scan the QR code or enter the setup key.</p>{qr}<details class="mb-3"><summary>Show setup key</summary><code>{secret}</code></details>{fields}"#
                    ),
                )
            } else if verify && managed {
                (
                    heading,
                    fields
                        .replace("Authenticator code", "Authenticator or recovery code")
                        .replace("inputmode=\"numeric\" maxlength=\"6\"", "maxlength=\"35\""),
                )
            } else {
                (heading, fields.into())
            };
            let remember = if !verify && remember {
                r#"<label class="form-check"><input class="form-check-input" type="checkbox" name="remember" value="1">Stay signed in on this trusted device</label>"#
            } else {
                ""
            };
            let mut headers = if verify {
                String::new()
            } else {
                cookie(if managed { LOGIN_CSRF } else { CSRF }, &csrf)
            };
            let notice = if failed {
                String::from(
                    r#"<div class="alert alert-danger" role="alert">Access denied. Check your credentials.</div>"#,
                )
            } else {
                String::new()
            };
            let lock = if let Some(delay) = delay {
                headers.push_str(&format!("Retry-After: {delay}\r\n"));
                format!(r#" disabled data-unlock-after="{delay}""#)
            } else {
                String::new()
            };
            let body = format!(
                r#"<!doctype html>
<html lang="en" data-bs-theme="light"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Access</title><link rel="stylesheet" href="/login/form.css">
<script src="/login/auth.js" defer></script></head><body>
<div class="page page-center"><main class="container container-tight py-5"><div class="card card-md"><div class="card-body">
<h1 class="h2 mb-3">{heading}</h1>{notice}
<form method="post" action="{operation}" data-sealed data-login>
<input type="hidden" name="_csrf" value="{csrf}">
<input type="hidden" name="_form" value="{form}">
{fields}{remember}
<button type="submit" class="btn btn-primary w-100 mt-2"{lock}>Continue</button>
<noscript>Enable JavaScript for secure sign-in.</noscript>
</form></div></div></main></div></body></html>"#
            );

            Ok(response(status, &headers, &body))
        }
    }
}

fn form(csrf: &str, token: &str, failed: bool) -> String {
    use std::fmt::Write;
    let mut zones = String::new();
    for zone in include_str!("../ysnp-management/zones.txt").lines() {
        let selected = if zone == "Europe/Vienna" {
            " selected"
        } else {
            ""
        };
        let _ = write!(zones, r#"<option{selected}>{zone}</option>"#);
    }
    let notice = if failed {
        r#"<div class="alert alert-danger" role="alert">Check the settings and the one-time token. Passwords must match and contain at least ten characters.</div>"#
    } else {
        ""
    };
    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Access</title>
<link rel="stylesheet" href="/login/form.css"><link rel="stylesheet" href="/_gate/choices.css">
<script src="/login/auth.js" defer></script><script src="/_gate/choices.js" defer></script></head>
<body><div class="page page-center"><main class="container container-tight py-5"><div class="card card-md"><div class="card-body">
<h1 class="h2 mb-3">Initial setup</h1>{notice}
<p class="text-secondary">Use the one-time token from the server console. It expires after 10 minutes.</p>
<form method="post" action="/_gate/setup" data-sealed data-login>
<input type="hidden" name="_csrf" value="{csrf}"><input type="hidden" name="_form" value="{token}">
<label class="form-label" for="token">One-time setup token</label>
<input class="form-control mb-3" type="password" id="token" name="token" maxlength="64" required autocomplete="off" data-secret disabled>
<label class="form-label" for="username">Username</label>
<input class="form-control mb-3" id="username" name="username" maxlength="100" required autocomplete="username" autocapitalize="none">
<label class="form-label" for="password">Password</label>
<input class="form-control mb-3" type="password" id="password" name="password" required autocomplete="new-password" minlength="10" data-secret disabled>
<label class="form-label" for="confirm">Confirm password</label>
<input class="form-control mb-3" type="password" id="confirm" name="confirm" required autocomplete="new-password" minlength="10" data-secret disabled>
<label class="form-label" for="timezone">Time zone</label>
<select id="timezone" name="timezone" class="form-select mb-3">{zones}</select>
<label class="form-check mb-3"><input class="form-check-input" type="checkbox" name="totp" value="1">Set up an authenticator</label>
<button class="btn btn-primary w-100" type="submit">Create administrator</button>
<noscript>Enable JavaScript for secure sign-in.</noscript></form></div></div></main></div></body></html>"#
    )
}
