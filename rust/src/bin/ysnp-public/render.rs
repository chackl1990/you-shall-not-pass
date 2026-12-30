use super::*;
use std::fmt::Write as _;

pub fn asset(name: &str) -> Option<&'static str> {
    match name {
        "form.css" => Some(include_str!("../../../../app/public/form.css")),
        "form.js" => Some(include_str!("../../../../app/public/form.js")),
        "auth.js" => Some(include_str!("../../../../app/public/auth.js")),
        "stream.js" => Some(include_str!("../../../../app/public/stream.js")),
        _ => None,
    }
}
fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn token(value: &str, len: usize) -> Option<&str> {
    (value.len() == len
        && value
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
    .then_some(value)
}

pub fn page(req: &Request, result: &V) -> Option<String> {
    let p = req.prefix;
    if !matches!(p, "/_gate/" | "/_access/") {
        return None;
    }
    let csrf = token(req.data.get("csrf")?, 64)?;
    let stream = req.data.get("scope")?.starts_with("streams:");
    let hidden = format!(r#"<input type="hidden" name="_csrf" value="{csrf}">"#);
    let mut html = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Access</title><link rel="stylesheet" href="{p}form.css"><script src="{p}auth.js" defer></script><script src="{p}form.js" defer></script></head><body><div class="page page-center"><main class="container container-tight py-5"><div class="card card-md"><div class="card-body">"#
    );
    let flags = result["flags"].as_str()?;
    let values = &result["values"];
    let field = |key: &str| values[key].as_str().map(escape);
    match (result["page"].as_str()?, result["stage"].as_str()?) {
        ("auth", stage) => {
            write!(html, r#"<h1 class="h2 mb-3">{}</h1>"#, field("title")?).ok()?;
            if flags.contains('e') {
                write!(
                    html,
                    r#"<div class="alert alert-danger" role="alert">{}</div>"#,
                    field("error")?
                )
                .ok()?;
            }
            let lock = if flags.contains('d') {
                let seconds = values["delay"].as_str()?.parse::<u32>().ok()?;
                format!(r#" disabled data-unlock-after="{seconds}""#)
            } else {
                String::new()
            };
            match stage {
                "login" | "change" | "verify" => {
                    let otp = stage == "login" && flags.contains('o');
                    let basic = flags.contains('b');
                    let form = token(values["form"].as_str()?, 104)?;
                    if stage == "verify" && flags.contains('q') {
                        if let Some(label)=values["label"].as_str(){
                            let secret=values["secret"].as_str()?;
                            if secret.len()!=32||!secret.bytes().all(|c|c.is_ascii_uppercase()||matches!(c,b'2'..=b'7')){return None}
                            let qr=ysnp::identity::enrollment_qr(label,secret,"Access").ok()?;
                            html.push_str(&qr);
                        }
                        write!(html, r#"<p>Enter this key in your authenticator app, then enter its six-digit code.</p><code>{}</code>"#, field("secret")?).ok()?;
                    } else if stage == "change" {
                        html.push_str("<p>Enter your current password and choose a new one with at least 10 characters.</p>");
                    }
                    write!(html, r#"<form action="{p}{stage}" method="post" data-sealed data-login>{hidden}<input type="hidden" name="_form" value="{form}">"#).ok()?;
                    if (stage == "login" && !otp) || (stage == "change" && basic) {
                        html.push_str(r#"<label class="form-label" for="username">Username</label><input class="form-control mb-3" name="username" id="username" required autocomplete="username" autocapitalize="none" spellcheck="false" pattern="[^\s:]{1,128}">"#);
                    }
                    if stage == "verify" || otp {
                        // Only offer backup codes for a verifier that accepts them.
                        // A text field preserves leading zeroes on numeric keyboards.
                        let (label, validation) = if otp || flags.contains('q') || flags.contains('t') {
                            ("Authenticator code", r#"maxlength="6" inputmode="numeric" pattern="[0-9]{6}""#)
                        } else {
                            ("Authenticator or recovery code", r#"maxlength="35" pattern="[0-9]{6}|[a-fA-F0-9]{32}|[a-fA-F0-9]{8}(-[a-fA-F0-9]{8}){3}""#)
                        };
                        write!(html, r#"<label class="form-label" for="code">{label}</label><input class="form-control form-control-lg text-center mb-3" id="code" name="code" type="text" autocomplete="one-time-code" spellcheck="false" autocapitalize="none" {validation} placeholder="000000" required data-secret disabled>"#).ok()?;
                    } else {
                        let label = if stage == "change" { "Current password" } else { "Password" };
                        write!(html, r#"<label class="form-label" for="password">{label}</label><input class="form-control mb-3" id="password" type="password" name="password" required maxlength="512" autocomplete="current-password" data-secret disabled>"#).ok()?;
                        if stage == "change" {
                            for (name, label) in [("new_password", "New password"), ("confirm", "Confirm password")] {
                                write!(html, r#"<label class="form-label" for="{name}">{label}</label><input class="form-control mb-3" id="{name}" type="password" name="{name}" minlength="10" maxlength="512" required autocomplete="new-password" data-secret disabled>"#).ok()?;
                            }
                        } else if !stream {
                            html.push_str(r#"<label class="form-check"><input class="form-check-input" name="remember" type="checkbox" value="1"><span class="form-check-label">Stay signed in on this trusted device</span></label>"#);
                        }
                    }
                    let label = match stage {
                        "login" => "Sign in",
                        "verify" => "Verify code",
                        _ => "Update password",
                    };
                    write!(html, r#"<button type="submit" class="btn btn-primary w-100 mt-2"{lock}>{label}</button><noscript>Enable JavaScript to send encrypted credentials.</noscript></form>"#).ok()?;
                    if matches!(stage, "verify" | "change") && !basic {
                        // Separate, CSRF-protected POST. No secret fields, no
                        // required inputs, and no retry timer on cancellation.
                        write!(html, r#"<form action="{p}logout" method="post">{hidden}<button type="submit" class="btn btn-link w-100 mt-2">Cancel</button></form>"#).ok()?;
                    }
                }
                "changed"=>html.push_str("<p>You can close this tab and reload the application.</p>"),
                "basic"=>write!(html,r#"<p>Use your browser’s sign-in prompt.</p><a class="btn" href="{p}change">Change password</a>"#).ok()?,
                "account"=>{
                    write!(html,"<p>Signed in as <b>{}</b></p>",field("username")?).ok()?;
                    if flags.contains('l'){write!(html,r#"<a class="btn" href="{p}change">Change password</a>"#).ok()?;}
                    write!(html,r#"<form method="post" action="{p}account">{hidden}<button class="btn" name="action" value="signout">Sign out all sessions</button></form>"#).ok()?;
                }
                "recovery"=>{
                    html.push_str("<p>Save these single-use recovery codes now.</p><ul>");
                    for code in values["codes"].as_array()? {write!(html,"<li>{}</li>",escape(code.as_str()?)).ok()?;}
                    let link=local_path(values["continue"].as_str()?,p)?;
                    write!(html,r#"</ul><a href="{link}" class="btn">Continue</a>"#).ok()?;
                }
                _=>return None,
            }
        }
        ("continue", "-") => html.push_str(
            r#"<a class="btn" id="continue-to-host" href="/">Continue to the application</a>"#,
        ),
        ("confirm_stream", "-") if stream => {
            write!(html,r#"<h1>Authorize access</h1><p>Keep this tab open. Other devices sharing your public IP can use this stream within the applicable connection window.</p><form method="post" action="{p}stream">{hidden}<button class="btn" name="action" value="confirm">Continue</button></form>"#).ok()?;
        }
        ("stream", "-") if stream && p == "/_gate/" => {
            let protocols = match (flags.contains('c'), flags.contains('u')) {
                (true, true) => "TCP / UDP",
                (true, false) => "TCP",
                (false, true) => "UDP",
                _ => return None,
            };
            let timeout = values["timeout"].as_u64()?;
            write!(html,r#"<section id="grant" data-timeout="{timeout}"><h1>{}</h1>
<p class="stream-peer">Authorized IP <strong>{}</strong> · {} {protocols}</p>
<p class="alert">Keep this tab open. Other devices sharing your public IP can use this stream while new connections are allowed. A lost connection expires after {timeout} seconds.</p>
<p id="status" role="status">Requesting access…</p><p id="windows"></p>"#,field("name")?,field("ip")?,values["port"].as_u64()?).ok()?;
            html.push_str(if flags.contains('r'){
                r#"<p class="stream-hint">Restricted · The first TCP connection or UDP datagram starts a separate 60-second window for that protocol.</p>"#
            }else{r#"<p class="alert alert-danger">Unrestricted (Insecure) · This mode has no automatic time limit for new connections.</p>"#});
            html.push_str(r#"<div class="stream-controls"><button id="pause" class="btn" type="button" disabled>Block new connections</button>"#);
            html.push_str(if flags.contains('r'){
                r#"<button id="renew" class="btn btn-primary" type="button" disabled>Allow new connections for 60 seconds</button>"#
            }else{r#"<button id="resume" class="btn btn-primary" type="button" disabled hidden>Allow new connections</button>"#});
            write!(html,r#"</div><p class="stream-hint">Blocking applies to this IP and keeps existing connections open.</p>
<table class="table" aria-label="Active connections"><thead><tr><th>Protocol</th><th>Source port</th><th>Duration</th></tr></thead><tbody id="connections"></tbody></table>
<form action="{p}logout" method="post">{hidden}<button class="btn btn-danger">Revoke access and sign out</button></form></section><script src="{p}stream.js" defer></script>"#).ok()?;
        }
        _ => return None,
    }
    html.push_str("</div></div></main></div></body></html>");
    Some(html)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn request(prefix: &'static str, scope: &str) -> Request {
        Request {
            data: [
                ("csrf".into(), "a".repeat(64)),
                ("scope".into(), scope.into()),
            ]
            .into(),
            prefix,
            asset: None,
            csrf_cookie: None,
            head: false,
            blocks: false,
        }
    }

    fn prompt(stage: &str, flags: &str) -> V {
        json!({"page":"auth","stage":stage,"flags":flags,
            "values":{"form":"b".repeat(104),"title":"Sign in","error":"<unsafe>","delay":"5"}})
    }

    #[test]
    fn verify_has_a_separate_csrf_protected_cancel_even_during_retry() {
        for prefix in ["/_gate/", "/_access/"] {
            let req = request(prefix, "hosts:8");
            let html = page(&req, &prompt("verify", "ted")).unwrap();
            assert!(html.contains(r#"disabled data-unlock-after="5""#));
            assert!(!html.contains("Please wait") && !html.contains("data-retry-after"));
            assert!(html.contains("&lt;unsafe&gt;"));
            assert!(html.contains(r#"inputmode="numeric" pattern="[0-9]{6}""#));
            assert!(html.contains(r#"maxlength="6""#));
            assert!(html.contains(r#"autocomplete="one-time-code""#));
            assert!(!html.contains("recovery code") && !html.contains("remember"));
            let (login, cancel) = html.split_once("</form>").unwrap();
            assert!(login.contains("data-secret disabled"));
            assert!(cancel.contains(&format!(r#"<form action="{prefix}logout" method="post">"#)));
            assert!(cancel.contains(&format!(r#"name="_csrf" value="{}""#, req.data["csrf"])));
            assert!(cancel.contains(">Cancel</button>"));
            for absent in [
                "_form",
                "data-secret",
                "data-sealed",
                "required",
                "disabled",
            ] {
                assert!(!cancel.contains(absent));
            }
        }
    }

    #[test]
    fn credential_controls_follow_the_current_step() {
        let host = request("/_gate/", "hosts:1");
        let login = page(&host, &prompt("login", "")).unwrap();
        assert!(login.contains(r#"name="remember""#));
        assert!(login.contains(r#"pattern="[^\s:]{1,128}""#));
        assert!(login.contains(r#"autocomplete="current-password" data-secret disabled"#));
        assert!(!login.contains("Cancel"));
        let stream = request("/_gate/", "streams:1");
        assert!(
            !page(&stream, &prompt("login", ""))
                .unwrap()
                .contains("remember")
        );
        let otp = page(&host, &prompt("login", "o")).unwrap();
        assert!(otp.contains(r#"pattern="[0-9]{6}""#));
        for absent in ["remember", "username", "password", "Cancel"] {
            assert!(!otp.contains(absent));
        }
        let recovery = page(&host, &prompt("verify", "")).unwrap();
        assert!(recovery.contains("recovery code") && recovery.contains(r#"maxlength="35""#));
        assert!(!recovery.contains("inputmode"));
        let change = page(&host, &prompt("change", "")).unwrap();
        assert!(change.contains("Current password") && change.contains("Cancel"));
        assert_eq!(change.matches(r#"minlength="10""#).count(), 2);
        assert!(
            !page(&host, &prompt("change", "b"))
                .unwrap()
                .contains("Cancel")
        );
    }

    #[test]
    fn invalid_form_metadata_is_never_interpolated() {
        let mut req = request("/_gate/", "hosts:1");
        let mut result = prompt("login", "");
        result["values"]["form"] = json!("\"><script>");
        assert!(page(&req, &result).is_none());
        req.data.insert("csrf".into(), "\"><script>".into());
        assert!(page(&req, &prompt("login", "")).is_none());
        assert!(page(&request("//outside/", "hosts:1"), &prompt("login", "")).is_none());
    }
}
