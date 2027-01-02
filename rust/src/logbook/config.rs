//! Filter query strings, credential markers, raw challenge paths and
//! unrecognised Host values *before* a log message can leave Angie.
use crate::{
    Result,
    management::{allowed_path, id},
    store::GatewayData,
};
use serde_json::Value;
use std::fmt::Write;

pub const MARKERS: &str = "token|password|secret|session|reset|invite|oauth|challenge|passcode|code|api-key|api_key|apikey|key|_sealed|_csrf|_form|verification|activate|recover|totp";
pub fn persist(item: &Value) -> bool {
    item["type"] != "management"
        && item
            .get("persist_access_log")
            .map_or(item["access_log"] != false, |v| v == true)
}
pub fn markers(s: &Value) -> Result<Vec<String>> {
    let mut extra = Vec::new();
    if let Some(values) = s.get("access_log_redact_terms") {
        for value in values.as_array().ok_or("invalid terms")? {
            let value = value.as_str().ok_or("invalid marker")?;
            if !(1..=64).contains(&value.len())
                || extra.len() >= 32
                || !value
                    .bytes()
                    .all(|v| v.is_ascii_alphanumeric() || b"._-".contains(&v))
            {
                return Err("invalid marker".into());
            }
            extra.push(value.to_ascii_lowercase());
        }
    }
    Ok(extra)
}
// Only these fixed route names may leave Angie for console requests.
// Omit query parameters, dynamic identifiers, private paths and form data.
pub(super) const ADMIN_PATHS: &[&str] = &[
    "/",
    "/login",
    "/login/challenge",
    "/_gate/setup",
    "/_gate/verify",
    "/_gate/logout",
    "/account",
    "/hosts",
    "/streams",
    "/filters",
    "/lists",
    "/users",
    "/user_lists",
    "/certificates",
    "/dns-providers",
    "/config",
    "/logs",
    "/locks",
    "/settings",
    "/monitoring",
    "/updates",
    "/backups",
    "/diagnostics",
];
const FORMAT: &str = r#"
map $request_uri $event_input {
  default /[redacted];
  ~*^/+[.]well-known/+acme-challenge /.well-known/acme-challenge/[redacted];
  "~^(?<gate_access_path>/[a-zA-Z0-9._~+/,:!=-]{0,1023})(?:[?]|$)" $gate_access_path;
}
map $event_input $event_path {
  default $event_input;
  /[redacted] /[redacted];
  /.well-known/acme-challenge/[redacted] /.well-known/acme-challenge/[redacted];
  "~*^(?<gate_log_prefix>.*?(?:@MARKERS@|(?:auth|otp)(?=/|$)))" "$gate_log_prefix/[redacted]";
}
@MAPS@
map $gate_log_scope $scoped_event_url {
  default "";
  @DEST@
}
map $forward_host $assigned_url {
  default "";
  "~^(?:[a-zA-Z0-9._-]{1,253}|\[[0-9a-fA-F:]{2,45}\])(?::\d{1,5})?$" $scoped_event_url;
}
map $host $unassigned_name {
  default /;
  "~^(?=[a-z0-9.-]{1,253}$)(?=[0-9.-]*[a-z])[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:[.][a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$" $host;
}
map $uri $ysnp_admin_path {
  default /[redacted];
  @ADMIN_PATHS@
}
map $gate_log_scope $event_url {
  default $assigned_url;
  admin $ysnp_admin_path;
  ~^default$ @UNASSIGNED@;
}
map $gate_log_scope $event_details {
  default @ALL@;
  @OVERRIDES@
}
map "$request_method:$sent_http_content_type" $log_content_stream {
  default false;
  "~*^(?:CONNECT:|(?!(?:HEAD):)[A-Z]+:(?:text/event-stream|multipart/x-mixed-replace)(?:[[:space:]]*;|$))" true;
}
map $status $log_long_lived { default false; 101 true; 204 false; 205 false; ~^2 $log_content_stream; }
map $event_details $event_ip { default ""; 1 $ysnp_ip; }
map $event_details $event_method { default ""; 1 $request_method; }
map $scheme $scheme_11 { default http1.1; https https1.1; }
map $server_protocol $log_protocol {
  "HTTP/1.1" $scheme_11;
  "HTTP/2.0" http2;
  "HTTP/2" http2;
  "HTTP/3.0" http3;
  "HTTP/3" http3;
  default $scheme;
}
map $upstream_header_time $log_proxy_suffix { default ""; ~[0-9]$ $gate_proxy_suffix; }
map $upstream_header_time $response_source { default upstream; "" angie; ~-$ angie; }
map $ysnp_auth_status $checked_source { 401 access-denied; 403 access-denied; default $response_source; }
map $status $error_source { default ""; 499 angie; ~^[45] $checked_source; }
map $uri $ysnp_acme { default ""; }
map "$ysnp_acme:$status" $log_source {
  default $error_source;
  local:200 acme-local;
  local:404 acme-missing;
  ~^device: acme-passthrough;
}
map $ysnp_reason $event_block {
  default "";
  global_block global_block;
  deny_list deny_list;
  hard_lock hard_lock;
  cloudflare_required cloudflare_required;
  default_deny default_deny;
  source_unavailable source_unavailable;
}
map $arg_format $ysnp_log_navigation { default 1; lines 0; history 0; }
map "$gate_log_scope:$uri" $event_needed {
  default 1;
  "admin:/metrics" 0;
  "admin:/logs" $ysnp_log_navigation;
  "admin:/monitoring/history" 0;
  ~^admin:/(?:_gate|login)/.*[.](?:js|css|woff2|svg|ico)$ 0;
  "admin:/monitoring/live" 0;
}
log_format safe escape=json '{"scope":"$gate_log_scope","ip":"$event_ip","method":"$event_method","bytes":$body_bytes_sent,"duration":$request_time,"long_lived":$log_long_lived,"status":$status,"url":"$event_url","received":$request_length,"source":"$log_source","scheme":"$log_protocol$log_proxy_suffix","block":"$event_block"@FILTER@}';
access_log syslog:server=unix:/run/config/events.sock,nohostname,tag=ysnp_access,severity=info safe if=$event_needed;
"#;
pub fn directives(data: &GatewayData, filtered: bool) -> Result<String> {
    let s = &data.settings;
    if s["monitoring_enabled"] == false {
        return Ok("access_log off;\n".into());
    }
    let all = s["access_log"] != false;
    let default = s["persist_unassigned_http"] != false;
    let mut extra = String::new();
    for key in markers(s)? {
        write!(extra, "|\\Q{key}\\E")?;
    }
    let mut overrides = String::new();
    if !all && default {
        overrides.push_str("~^default$ 1;\n")
    }
    let mut maps = String::new();
    let mut urls = String::new();
    for (kind, items) in [("hosts", &data.hosts), ("streams", &data.streams)] {
        for item in items
            .iter()
            .filter(|v| v["enabled"] != false && v["type"] != "management")
        {
            // The relay sends raw TCP/UDP events separately. Only a
            // stream's sign-in page can emit HTTP access logs from Angie.
            if kind == "streams" && !crate::routes::live::stream_portal(item) {
                continue;
            }
            let n = id(item)?;
            let persist = persist(item);
            let details = persist || all && item["access_log"] != false;
            if details != all {
                writeln!(overrides, "{kind}:{n} {};", u8::from(details))?;
            }
            if !persist {
                continue;
            }
            let suffix = match item["access_log_url"].as_str().unwrap_or("sanitized") {
                "sanitized" => "$event_path".to_string(),
                "domain" => String::new(),
                "disabled" => continue,
                "allowlist" => {
                    let var = format!("$event_path_{kind}_{n}");
                    writeln!(maps, "map $event_path {var} {{ default \"\";")?;
                    let entries = item["access_log_paths"]
                        .as_array()
                        .filter(|v| v.len() <= 64)
                        .ok_or("invalid URL allowlist")?;
                    for group in entries.chunks(8) {
                        let mut paths = Vec::new();
                        for path in group {
                            let path = path
                                .as_str()
                                .filter(|s| s.len() <= 256 && allowed_path(s))
                                .ok_or("invalid access URL")?;
                            paths.push(format!("\\Q{path}\\E"));
                        }
                        writeln!(maps, "\"~^(?:{})$\" $event_path;", paths.join("|"))?;
                    }
                    maps.push_str("}\n");
                    var
                }
                _ => return Err("invalid URL log option".into()),
            };
            writeln!(urls, "{kind}:{n} \"$scheme://$forward_host{suffix}\";")?;
        }
    }
    let admin_paths = ADMIN_PATHS
        .iter()
        .map(|path| format!("{path} {path};"))
        .collect::<Vec<_>>()
        .join("\n  ");
    Ok(FORMAT
        .replace("@ADMIN_PATHS@", &admin_paths)
        .replace(
            "@FILTER@",
            if filtered {
                r#","filter":"$ysnp_filter""#
            } else {
                ""
            },
        )
        .replace("@MARKERS@", &format!("{MARKERS}{extra}"))
        .replace("@ALL@", if all { "1" } else { "0" })
        .replace("@MAPS@", &maps)
        .replace("@DEST@", &urls)
        .replace("@OVERRIDES@", &overrides)
        .replace(
            "@UNASSIGNED@",
            if default { "$unassigned_name" } else { "\"\"" },
        ))
}

#[test]
fn raw_stream_logging_does_not_change_the_http_configuration() {
    use serde_json::json;
    let mut data: GatewayData = serde_json::from_value(json!({
        "settings": {}, "hosts": [], "streams": [], "lists": [],
        "locks": [], "members": [], "user_lists": [], "certificates": []
    }))
    .unwrap();
    let original = directives(&data, false).unwrap();
    data.streams
        .push(json!({"id":7, "login":"none", "persist_access_log":true}));
    assert_eq!(directives(&data, false).unwrap(), original);
    data.streams[0]["login"] = json!("gui");
    assert!(directives(&data, false).unwrap().contains("streams:7 "));
    data.streams[0]["enabled"] = json!(false);
    assert_eq!(directives(&data, false).unwrap(), original);
}
