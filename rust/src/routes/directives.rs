//! Parse token boundaries the same way as Angie. Quoted values may contain
//! comments, braces and semicolons. Never allow a snippet to close its scope
//! or select logging paths, request buffers, an include file or an executable.
use crate::Result;
use std::collections::{BTreeMap, BTreeSet};

pub(crate) const BUFFER_FLAGS: [&str; 2] = ["proxy_buffering", "proxy_request_buffering"];

#[derive(Default)]
pub(super) struct Snippet {
    pub text: String,
    pub names: BTreeSet<String>,
    // A nested location or a comment must not enable buffering for a host.
    pub buffering: BTreeMap<String, bool>,
    pub body_buffer_size: bool,
}
impl Snippet {
    fn directive(&mut self, words: &[String], depth: usize) -> Result<()> {
        let name = words
            .first()
            .ok_or("missing directive")?
            .to_ascii_lowercase();
        if !name.bytes().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, b'-' | b'_' | b'.' | b':' | b'/' | b'~' | b'*' | b'$')
        }) && !words.is_empty()
        {
            // Complex match expressions are valid inside a map. Angie still
            // validates all syntax before this input can become active.
            if !self.names.contains("map") {
                return Err("invalid directive".into());
            }
        }
        if name.starts_with("acme_")
            || name.ends_with("_temp_path")
            || matches!(
                name.as_str(),
                "acme"
                    | "load_module"
                    | "include"
                    | "daemon"
                    | "user"
                    | "pid"
                    | "env"
                    | "error_log"
                    | "access_log"
                    | "log_format"
                    | "proxy_store"
                    | "fastcgi_store"
                    | "scgi_store"
                    | "uwsgi_store"
                    | "auth_request"
                    | "auth_request_set"
                    | "set_real_ip_from"
                    | "real_ip_header"
                    | "real_ip_recursive"
                    | "api"
                    | "api_config_files"
                    | "ssl_certificate_key"
                    | "perl"
                    | "perl_modules"
                    | "perl_require"
                    | "js_import"
                    | "js_include"
            )
            || words.iter().any(|w| {
                w.contains("/run/config")
                    || w.contains("/run/gateway")
                    || w.contains("/run/console")
                    || w.contains("/run/certificates")
                    || w.contains("$ysnp_")
            })
        {
            return Err("reserved Angie directive".into());
        }
        if depth == 0
            && BUFFER_FLAGS.contains(&name.as_str())
            && let [_, value] = words
            && matches!(value.to_ascii_lowercase().as_str(), "on" | "off")
        {
            self.buffering
                .insert(name.clone(), value.eq_ignore_ascii_case("on"));
        }
        if depth == 0 && name == "client_body_buffer_size" {
            self.body_buffer_size = true;
        }
        self.names.insert(name);
        Ok(())
    }
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.len() > 262144 || raw.contains('\0') {
            return Err("invalid snippet".into());
        }
        let mut result = Self::default();
        let mut token = String::new();
        let mut words = vec![];
        let mut started = false;
        let mut chars = raw.chars().peekable();
        let mut quote = None;
        let mut depth = 0usize;
        while let Some(c) = chars.next() {
            if c == '\\' {
                let next = chars.next().ok_or("unfinished escape")?;
                token.push(next);
                started = true;
                continue;
            }
            if let Some(q) = quote {
                if c == q {
                    quote = None;
                } else {
                    token.push(c);
                }
                continue;
            }
            if c == '#' && !started {
                for c in chars.by_ref() {
                    if c == '\n' {
                        break;
                    }
                }
                continue;
            }
            if matches!(c, '"' | '\'') {
                quote = Some(c);
                started = true;
                continue;
            }
            if c == '{' && token.ends_with('$') {
                token.push(c);
                loop {
                    let part = chars.next().ok_or("unfinished variable")?;
                    if !part.is_ascii_alphanumeric() && !matches!(part, '_' | '}') {
                        return Err("invalid variable".into());
                    }
                    token.push(part);
                    if part == '}' {
                        break;
                    }
                }
                continue;
            }
            if c.is_ascii_whitespace() || matches!(c, ';' | '{' | '}') {
                if started {
                    words.push(std::mem::take(&mut token));
                    started = false;
                }
                match c {
                    ';' | '{' => {
                        result.directive(&words, depth)?;
                        if c == '{' {
                            depth += 1;
                            if depth > 16 {
                                return Err("snippet nesting limit".into());
                            }
                        }
                        words.clear();
                    }
                    '}' => {
                        if depth == 0 || !words.is_empty() {
                            return Err("invalid closing brace".into());
                        }
                        depth -= 1;
                    }
                    _ => (),
                }
            } else {
                token.push(c);
                started = true;
            }
        }
        if started || quote.is_some() || depth != 0 || !words.is_empty() {
            return Err("unfinished snippet".into());
        }
        if !result.names.is_empty() {
            result.text = format!("{raw}\n");
        }
        Ok(result)
    }
}

// Show the same effective switches on older records, including imported
// hosts with explicit server-level directives. Leave the stored row intact.
pub(crate) fn buffering(host: &serde_json::Value) -> BTreeMap<String, bool> {
    let mut flags = host["advanced"]
        .as_str()
        .filter(|s| !s.is_empty())
        .and_then(|s| Snippet::parse(s).ok())
        .map(|s| s.buffering)
        .unwrap_or_default();
    for key in BUFFER_FLAGS {
        flags.entry(key.to_string()).or_insert(host[key] == true);
    }
    flags
}

pub fn validate(raw: &str) -> Result<()> {
    Snippet::parse(raw).map(|_| ())
}

pub(crate) fn importable(raw: &str) -> bool {
    Snippet::parse(raw).is_ok_and(|s| {
        s.names.iter().all(|n| {
            matches!(
                n.as_str(),
                "add_header"
                    | "proxy_hide_header"
                    | "proxy_pass_header"
                    | "proxy_set_header"
                    | "proxy_redirect"
                    | "proxy_connect_timeout"
                    | "proxy_read_timeout"
                    | "proxy_send_timeout"
                    | "proxy_buffering"
                    | "proxy_request_buffering"
                    | "proxy_buffers"
                    | "proxy_buffer_size"
                    | "proxy_busy_buffers_size"
                    | "send_timeout"
                    | "client_max_body_size"
                    | "client_body_buffer_size"
                    | "expires"
                    | "gzip"
                    | "gzip_types"
                    | "gzip_min_length"
                    | "if"
                    | "return"
                    | "rewrite"
                    | "set"
                    | "proxy_cookie_path"
                    | "proxy_cookie_domain"
            )
        })
    })
}
