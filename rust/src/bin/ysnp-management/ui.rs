// Fixed pages for the admin preview. No code, session or CSRF value is put in
// a URL. Each sensitive operation has its own single-use confirmation field.
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Channel {
    Release,
    Prerelease,
    Custom(String),
}

#[derive(Deserialize)]
struct Status {
    channel: Channel,
    selected: Option<String>,
    previous: Option<String>,
}

const STYLE: &str = r#"
:root{color-scheme:light;--bg:#f4f6fa;--card:#fff;--ink:#17243a;--sub:#52647d;--line:#dbe3ec;--blue:#1759bb;--tint:#edf5ff;--nav:#102239}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,sans-serif}
h1,h2,p,dl{margin:0}h1{font-size:clamp(1.7rem,4vw,2.1rem);letter-spacing:-.04em;line-height:1.2}
h2{font-size:1.15rem;letter-spacing:-.02em}h2+p,h1+p{margin-top:.35rem}
p,dt,small{color:var(--sub)}small{font-size:.875rem;display:block}
a{color:var(--blue)}code{font: .85rem/1.5 ui-monospace,monospace;overflow-wrap:anywhere}
.kicker{font-size:.74rem;letter-spacing:.11em;text-transform:uppercase;font-weight:700;color:var(--blue);margin-bottom:.55rem}
.layout{display:grid;grid-template-columns:15rem minmax(0,1fr);min-height:100vh}
aside{background:var(--nav);padding:2rem 1.15rem;color:#fff;display:flex;flex-direction:column;gap:2.5rem}
.brand{font-size:1.06rem;font-weight:700;letter-spacing:-.025em}
.brand small{color:#aac4e1;font-weight:400;letter-spacing:0;margin-top:.25rem}
nav a,.logout{display:block;color:#e5eefa;text-decoration:none;padding:.75rem .9rem;border-radius:.5rem}
nav a[aria-current],nav a:hover,.logout:hover{background:#234260;color:#fff}
aside form{margin-top:auto}.logout{background:none;border:1px solid #536c88;width:100%}
main{width:min(100%,65rem);margin-inline:auto;padding:clamp(1rem,4vw,3rem);display:grid;align-content:start;gap:1.25rem}
header,.flex{display:flex;justify-content:space-between;align-items:center;gap:1rem;flex-wrap:wrap}
section,.card{background:var(--card);border:1px solid var(--line);border-radius:.9rem;padding:clamp(1rem,3vw,1.55rem);box-shadow:0 2px 6px #0e22300a}
section{scroll-margin:1rem}
dl{display:grid;grid-template-columns:1fr 1fr;gap:1rem;margin-top:1.25rem;padding-top:1.15rem;border-top:1px solid var(--line)}
dt{font-size:.86rem}dd{margin:.4rem 0 0;font-weight:600}
dd code{word-break:break-all}
fieldset{border:0;padding:0;margin:0;min-width:0}legend{padding:0;font-size:1.15rem;font-weight:700;letter-spacing:-.02em}
.choices{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:.75rem;margin:1.05rem 0}
.choice{cursor:pointer;display:flex;gap:.55rem;align-items:flex-start;padding:.95rem;border:1px solid var(--line);border-radius:.6rem}
.choice:has(:checked){background:var(--tint);border-color:var(--blue)}
.choice small{margin-top:.25rem}input[type=radio]{flex-shrink:0;margin:.23rem 0 0;accent-color:var(--blue);height:1rem;width:1rem}
label.field{display:block;font-weight:600;font-size:.9rem}
input:not([type=hidden],[type=radio]),button{font:inherit;border:1px solid var(--line);border-radius:.5rem;min-height:2.8rem;padding:.65rem .95rem}
input:not([type=hidden],[type=radio]){width:100%;margin-top:.35rem;background:var(--card);color:var(--ink);font-weight:400}
input::placeholder{color:var(--sub)}
button{cursor:pointer;font-weight:600;color:#fff;background:var(--blue);border-color:transparent}
button:hover{filter:brightness(.91)}:focus-visible{outline:3px solid #e29b23;outline-offset:3px}
.confirm{display:flex;gap:.85rem;align-items:flex-end;flex-wrap:wrap;margin-top:1rem}
.confirm label{flex:1 1 14rem}.confirm button{flex:0 1 auto}
.note,.notice{border-radius:.55rem;background:var(--tint);padding:.9rem 1rem;color:var(--ink);overflow-wrap:anywhere}
.notice{border-left:4px solid var(--blue);white-space:pre-wrap}
.note code{display:block;margin-top:.35rem}
.tag{color:var(--blue);font-weight:600;overflow-wrap:anywhere}
.entry{min-height:100vh;display:grid;place-items:center;padding:1rem}
.entry main{padding:0;max-width:26rem}.entry h1{font-size:1.65rem}
.entry form,.entry .notice{margin-top:1.35rem}
.entry button{width:100%;margin-top:1rem}
@media(max-width:60rem){.choices,dl{grid-template-columns:1fr}.choice{padding:.75rem}}
@media(max-width:45rem){.layout{grid-template-columns:minmax(0,1fr);grid-template-rows:auto 1fr}aside{padding:1rem;display:grid;grid-template-columns:1fr auto;align-items:center;gap:1rem}aside form{grid-area:1/2;margin:0}nav{grid-column:1/-1;display:flex;flex-wrap:wrap}nav a{padding:.6rem .8rem}.confirm button{width:100%}}
@media(prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#0e1929;--card:#16263b;--ink:#ebf3fc;--line:#374d67;--sub:#b1c2d8;--blue:#89bfff;--tint:#1f3855}button:not(.logout){background:#185dbf}}
"#;

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn document(title: &str, body: &str) -> String {
    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="referrer" content="no-referrer"><title>{title}</title><style>{STYLE}</style></head><body>{body}</body></html>"#
    )
}
fn hidden(csrf: &str) -> String {
    format!(
        r#"<input type="hidden" name="_csrf" value="{}">"#,
        escape(csrf)
    )
}
fn notice(message: &str) -> String {
    if message.is_empty() {
        String::new()
    } else {
        format!(
            r#"<div class="notice" role="status">{}</div>"#,
            escape(message)
        )
    }
}

// Keep software names and operating instructions behind authentication.
pub(super) fn login(csrf: &str, message: &str) -> String {
    let hidden = hidden(csrf);
    let status = notice(message);
    document(
        "Sign in",
        &format!(
            r#"<div class="entry"><main><div class="card">
<h1>Administrator sign-in</h1>
<p>Enter the one-time code you generated in the server console.</p>
{status}
<form method="post" action="/login">{hidden}
<label class="field">One-time code<input type="password" name="token" autocomplete="one-time-code" spellcheck="false" required></label>
<button type="submit">Sign in</button>
</form></div></main></div>"#
        ),
    )
}

fn revision(id: Option<&str>, fallback: &str) -> String {
    match id {
        Some(sha) => format!("<code>{}</code>", escape(sha)),
        None => fallback.to_owned(),
    }
}

fn controls(hidden: &str, state: Status) -> String {
    let (active, tag, label) = match state.channel {
        Channel::Release => ("release", String::new(), "Release".to_owned()),
        Channel::Prerelease => ("prerelease", String::new(), "Prerelease".to_owned()),
        Channel::Custom(raw) => {
            let tag = escape(&raw);
            let name = format!("Custom Release · {tag}");
            ("custom", tag, name)
        }
    };
    let next = revision(state.selected.as_deref(), "Bundled application");
    let previous = revision(state.previous.as_deref(), "No previous selection");
    let choices=[
        ("release","Release","Latest published stable release."),
        ("prerelease","Prerelease","Latest available preview build."),
        ("custom","Custom Release","A specific published version."),
    ].into_iter().map(|(value,name,info)|{
        let checked=if active==value{" checked"}else{""};
        format!(r#"<label class="choice"><input type="radio" name="channel" value="{value}" required{checked}><span><strong>{name}</strong><small>{info}</small></span></label>"#)
    }).collect::<String>();
    format!(
        r#"<section aria-labelledby="selected">
<div class="flex"><div><h2 id="selected">Saved channel</h2><p class="tag">{label}</p></div>
<form method="post" action="/updates">{hidden}<button type="submit" name="action" value="check">Check for updates</button></form></div>
<dl><div><dt>Selected for next restart</dt><dd>{next}</dd></div><div><dt>Previous selection</dt><dd>{previous}</dd></div></dl>
</section>
<div class="note">Generate a fresh code on the server for each channel change or update you stage.
<code>docker compose -p ysnp-rust-dev -f dockerbuild/rust/compose.yaml exec -T --user 110:110 angie /usr/local/bin/ysnp-management token</code></div>
<section id="channel"><form method="post" action="/updates">{hidden}
<fieldset><legend>Update channel</legend>
<p>Save your choice before checking for updates or staging a version.</p>
<div class="choices">{choices}</div>
<label class="field">Release tag <small>Required only for Custom Release.</small>
<input type="text" name="tag" value="{tag}" placeholder="v1.2.3" maxlength="128" spellcheck="false" autocomplete="off"></label>
</fieldset>
<div class="confirm"><label class="field">One-time code for channel change<input type="password" name="confirm" required autocomplete="off" spellcheck="false"></label>
<button type="submit" name="action" value="channel">Save channel</button></div>
</form></section>
<section id="stage"><h2>Stage a signed update</h2>
<p>Download and verify the application from the saved channel <strong class="tag">{label}</strong>. The selected version takes effect on the next container restart. Staging never restarts the container automatically.</p>
<form method="post" action="/updates">{hidden}
<div class="confirm"><label class="field">One-time code for staging<input type="password" name="confirm" required autocomplete="off" spellcheck="false"></label>
<button type="submit" name="action" value="stage">Stage update</button></div>
</form></section>"#
    )
}

pub(super) fn page(csrf: &str, status: &str, message: &str) -> String {
    let hidden = hidden(csrf);
    let message = notice(message);
    let (nav,content)=match serde_json::from_str::<Status>(status) {
        Ok(state)=>(r##"<a href="#channel">Channel</a><a href="#stage">Stage update</a>"##,controls(&hidden,state)),
        Err(_)=>("",r#"<section><h2>Update status unavailable</h2><p>Reload the page to try again.</p></section>"#.to_owned()),
    };
    document(
        "Application updates",
        &format!(
            r#"<div class="layout">
<aside><div class="brand">YouShallNotPass<small>Administration preview</small></div>
<nav aria-label="Administration"><a aria-current="page" href="/updates">Updates</a>{nav}</nav>
<form method="post" action="/logout">{hidden}<button class="logout" type="submit">Sign out</button></form></aside>
<main><header><div><p class="kicker">Management</p><h1>Application updates</h1>
<p>This preview manages signed application updates only.</p></div></header>
{message}{content}</main></div>"#
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn login_is_neutral_and_never_renders_unsanitized_values() {
        let html = login("a\"b", "<img src=x> & 'error'");
        assert!(html.contains(r#"method="post" action="/login""#));
        assert!(html.contains(r#"name="_csrf" value="a&quot;b""#));
        assert!(html.contains(r#"type="password" name="token""#));
        assert!(html.contains("&lt;img src=x&gt; &amp; &#39;error&#39;"));
        for text in [
            "ysnp",
            "YouShallNotPass",
            "angie",
            "<img",
            "<script",
            "http://",
            "https://",
        ] {
            assert!(!html.contains(text));
        }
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
            assert!(html.contains(&format!(
                r#"name="channel" value="{active}" required checked"#
            )));
            assert_eq!(html.matches(" checked").count(), 1);
            assert!(html.contains(&"a".repeat(40)) && html.contains(&"b".repeat(40)));
            assert_eq!(
                html.contains(r#"name="tag" value="v2.1.0-beta.3""#),
                active == "custom"
            );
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
            assert!(!html.contains("<script") && !html.contains("https://"));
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
