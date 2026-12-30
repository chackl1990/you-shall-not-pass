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

pub fn page(req: &Request, result: &V) -> Option<String> {
    let p = req.prefix;
    let csrf = &req.data["csrf"];
    let stream = req.data["scope"].starts_with("streams:");
    let hidden = format!(r#"<input type="hidden" name="_csrf" value="{csrf}">"#);
    let mut html = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Access</title><link rel="stylesheet" href="{p}form.css"><script src="{p}auth.js" defer></script><script src="{p}form.js" defer></script></head><body><main class="container"><div class="card">"#
    );
    let flags = result["flags"].as_str()?;
    let values = &result["values"];
    let field = |key: &str| values[key].as_str().map(escape);
    match (result["page"].as_str()?, result["stage"].as_str()?) {
        ("auth", stage) => {
            write!(html, "<h1>{}</h1>", field("title")?).ok()?;
            if flags.contains('e') {
                write!(
                    html,
                    r#"<div class="alert alert-danger" role="alert">{}</div>"#,
                    field("error")?
                )
                .ok()?;
            }
            if flags.contains('d') {
                let seconds = values["delay"].as_str()?.parse::<u32>().ok()?;
                write!(html,r#"<p role="status" data-retry-after="{seconds}">Please wait before trying again.</p>"#).ok()?;
            }
            match stage {
                "login"|"change"|"verify"=>{
                    let otp=stage=="login" && flags.contains('o');
                    if stage=="verify" && flags.contains('q'){
                        write!(html,r#"<p>Enter this key in your authenticator app, then enter its six-digit code.</p><code>{}</code>"#,field("secret")?).ok()?;
                    }
                    write!(html,r#"<form action="{p}{stage}" method="post" data-sealed>{hidden}<input type="hidden" name="_form" value="{}">"#,field("form")?).ok()?;
                    if (stage=="login" && !otp) || (stage=="change" && flags.contains('b')){
                        html.push_str(r#"<label class="form-label" for="username">Username</label><input class="form-control" name="username" id="username" required autocomplete="username" autocapitalize="none">"#);
                    }
                    if stage=="verify" || otp {
                        let label=if otp || flags.contains('q'){"Authenticator code"}else{"Authenticator or recovery code"};
                        write!(html,r#"<label class="form-label" for="code">{label}</label><input class="form-control" name="code" id="code" required autocomplete="one-time-code" spellcheck="false" maxlength="35" data-secret disabled>"#).ok()?;
                    }else{
                        html.push_str(r#"<label class="form-label" for="password">Password</label><input class="form-control" id="password" type="password" name="password" required autocomplete="current-password" data-secret disabled>"#);
                        if stage=="change"{
                            for (name,label) in [("new_password","New password"),("confirm","Confirm password")]{
                                write!(html,r#"<label class="form-label" for="{name}">{label}</label><input class="form-control" id="{name}" type="password" name="{name}" minlength="10" required autocomplete="new-password" data-secret disabled>"#).ok()?;
                            }
                        }else if !stream {
                            html.push_str(r#"<label class="form-check"><input class="form-check-input" name="remember" type="checkbox" value="1">Stay signed in on this trusted device</label>"#);
                        }
                    }
                    html.push_str(r#"<button class="btn btn-primary">Continue</button><noscript>Enable JavaScript for secure sign-in.</noscript></form>"#);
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
            write!(html,r#"<section id="grant" data-timeout="{timeout}"><h1>{}</h1><p id="status" role="status">Requesting access…</p><p>Authorized IP <strong>{}</strong> · {} {protocols}</p><p class="alert">Keep this tab open. Other devices sharing your IP can use this stream while new connections are allowed. A lost connection expires after {timeout} seconds.</p><p id="windows"></p>"#,field("name")?,field("ip")?,values["port"].as_u64()?).ok()?;
            html.push_str(if flags.contains('r'){
                r#"<p>New flows are admitted for 60 seconds after the first connection or datagram of each protocol.</p><button id="renew" class="btn" type="button" disabled>Allow new connections for 60 seconds</button>"#
            }else{r#"<p class="alert alert-danger">Unrestricted (Insecure). Any client sharing your IP can open new connections during this grant.</p>"#});
            write!(html,r#"<table class="table"><thead><tr><th>Protocol</th><th>Source port</th><th>Duration</th></tr></thead><tbody id="connections"></tbody></table><form action="{p}logout" method="post">{hidden}<button class="btn">Revoke access and sign out</button></form></section><script src="{p}stream.js" defer></script>"#).ok()?;
        }
        _ => return None,
    }
    html.push_str("</div></main></body></html>");
    Some(html)
}
