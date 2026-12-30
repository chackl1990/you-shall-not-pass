//! Parse complete native and legacy records before applying the caller's
//! service list. Search alternatives must match on the same record.
use super::{Result, Value, receiver};
use std::collections::BTreeSet;

const REASONS: &[&str] = &[
    "global_block",
    "hard_lock",
    "deny_list",
    "cloudflare_required",
    "default_deny",
    "unassigned_host",
    "invalid_request",
    "source_unavailable",
    "upstream_timeout",
    "upstream_gateway_error",
    "upstream_empty_response",
];
const SOURCES: &[&str] = &[
    "acme-ruby",
    "acme-local",
    "acme-passthrough",
    "acme-missing",
    "upstream",
    "angie",
    "nginx",
    "access-denied",
];

#[derive(Default)]
pub(super) struct Fields<'a> {
    label: &'a str,
    pub ip: &'a str,
    scheme: &'a str,
    country: &'a str,
    status: &'a str,
    source: &'a str,
    reason: &'a str,
    url: &'a str,
}
fn code(v: &str) -> bool {
    v.len() == 2 && v.bytes().all(|b| b.is_ascii_uppercase())
}
pub(super) fn service(scope: &str) -> bool {
    scope.split_once(':').is_some_and(|(kind, id)| {
        matches!(kind, "streams" | "hosts")
            && !id.starts_with('0')
            && id.bytes().all(|b| b.is_ascii_digit())
            && id.parse::<i64>().is_ok_and(|n| n > 0)
    })
}
fn timestamp(s: &str) -> bool {
    s.len() == 20
        && s.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 => b == b'-',
            10 => b == b'T',
            13 | 16 => b == b':',
            19 => b == b'Z',
            _ => b.is_ascii_digit(),
        })
}
fn url(input: &str) -> bool {
    let Some(rem) = input
        .strip_prefix("https://")
        .or_else(|| input.strip_prefix("http://"))
    else {
        return false;
    };
    let (host, path) = rem.split_once('/').unwrap_or((rem, ""));
    !host.is_empty()
        && host.len() <= 261
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-[]:".contains(&b))
        && path.len() <= 1023
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._~+%/,:!=[]-".contains(&b))
}
impl<'a> Fields<'a> {
    pub fn from_value(row: &'a Value, status: &'a str) -> Self {
        let field = |k: &str| row[k].as_str().unwrap_or_default();
        Self {
            label: field("scope"),
            ip: field("ip"),
            scheme: field("scheme"),
            country: field("country"),
            status,
            source: field("source"),
            reason: row["block"].as_str().unwrap_or_else(|| field("reason")),
            url: field("url"),
        }
    }
    pub fn parse(line: &'a str) -> Option<Self> {
        let mut words = line.split(' ').peekable();
        if !timestamp(words.next()?) {
            return None;
        }
        let mut fields = Self::default();
        let first = words.next()?;
        fields.label = if receiver::protocol(first) {
            fields.scheme = first;
            words.next()?
        } else {
            first
        };
        let legacy = service(fields.label);
        if !legacy
            && (!(1..=120).contains(&fields.label.len())
                || !fields.label.as_bytes()[0].is_ascii_alphanumeric()
                || !fields
                    .label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)))
        {
            return None;
        }
        let token = words.next()?;
        if legacy {
            if !fields.scheme.is_empty() {
                return None;
            }
            fields.ip = token;
        } else if code(token) {
            fields.country = token;
            fields.ip = words.next()?;
        } else {
            fields.ip = token;
            let maybe_flag = words.next()?;
            fields.country = if maybe_flag == "🌐"
                || maybe_flag.chars().count() == 2
                    && maybe_flag.chars().all(|v| ('🇦'..='🇿').contains(&v))
            {
                words.next()?
            } else {
                maybe_flag
            };
            if !code(fields.country) {
                return None;
            }
        }
        crate::access::address(fields.ip).ok()?;
        let method = words.next()?;
        if !(2..=12).contains(&method.len()) || !method.bytes().all(|b| b.is_ascii_uppercase()) {
            return None;
        }
        fields.status = words.next()?;
        if !(1..=3).contains(&fields.status.len())
            || !fields.status.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        words.next()?.parse::<u64>().ok()?;
        if !legacy {
            if let Some(source) = words.next_if(|s| SOURCES.contains(s)) {
                fields.source = source;
            }
            if let Some(reason) = words.next_if(|s| s.starts_with("reason=")) {
                fields.reason = &reason[7..];
                if !REASONS.contains(&fields.reason) {
                    return None;
                }
            }
        }
        if let Some(v) = words.next_if(|s| s.starts_with("http")) {
            if !url(v) {
                return None;
            }
            fields.url = v;
        }
        if let Some(v) = words.next_if(|s| s.starts_with("host=")) {
            if &v[5..] != "/" && !receiver::visible_name(&v[5..]) {
                return None;
            }
        }
        if words.next().is_some() {
            return None;
        }
        Some(fields)
    }
    pub fn authorized(
        &self,
        scopes: &BTreeSet<String>,
        folder: &str,
        label: Option<&str>,
        all: bool,
    ) -> bool {
        if service(self.label) {
            (folder.is_empty() || folder == self.label) && (all || scopes.contains(self.label))
        } else {
            label == Some(self.label) && (all || scopes.contains(folder))
        }
    }
}

enum Tag {
    Source,
    Protocol,
    Reason,
    Status,
    Country,
    Line,
    Url,
}
struct Term {
    tag: Tag,
    key: String,
    negative: bool,
}
pub(super) struct Search(Vec<Vec<Term>>);
impl Search {
    pub fn parse(s: &str) -> Result<Self> {
        if s.chars().count() > 256 {
            return Err("search is too long".into());
        }
        let mut terms = 0;
        let mut groups = Vec::new();
        for group in s.to_ascii_lowercase().split('|') {
            let mut list = Vec::new();
            for word in group.split_whitespace() {
                terms += 1;
                let negative = word.starts_with('-');
                let word = word.strip_prefix('-').unwrap_or(word);
                if word.is_empty() || terms > 16 {
                    return Err("invalid log search".into());
                }
                let reason = word.strip_prefix("reason=").unwrap_or(word);
                let (tag, key) = if REASONS.contains(&reason) {
                    (Tag::Reason, reason)
                } else if SOURCES.contains(&word) && word.starts_with("acme-") {
                    (Tag::Source, word)
                } else if receiver::protocol(word) {
                    (Tag::Protocol, word)
                } else if word.len() == 2 && word.bytes().all(|b| b.is_ascii_alphabetic()) {
                    (Tag::Country, word)
                } else if word.len() == 3 && word.bytes().all(|b| b.is_ascii_digit()) {
                    (Tag::Status, word)
                } else if word.len() == 3
                    && word.as_bytes()[0].is_ascii_digit()
                    && matches!(&word[1..], "xx" | "**")
                {
                    (Tag::Status, &word[..1])
                } else if negative && !word.starts_with("url:") {
                    (Tag::Line, word)
                } else {
                    (Tag::Url, word.strip_prefix("url:").unwrap_or(word))
                };
                list.push(Term {
                    tag,
                    key: key.into(),
                    negative,
                });
            }
            if !list.is_empty() {
                groups.push(list);
            }
        }
        Ok(Self(groups))
    }
    pub fn matches(&self, row: &Fields<'_>, line: &str) -> bool {
        self.0.is_empty()
            || self.0.iter().any(|group| {
                group.iter().all(|term| {
                    let key = term.key.as_str();
                    let found = match term.tag {
                        Tag::Status => row.status.len() == 3 && row.status.starts_with(key),
                        Tag::Country => row.country.eq_ignore_ascii_case(key),
                        Tag::Source => row.source == key,
                        Tag::Reason => row.reason == key,
                        Tag::Protocol => {
                            row.scheme == key
                                || row
                                    .scheme
                                    .strip_prefix(key)
                                    .is_some_and(|v| v.starts_with('-'))
                        }
                        Tag::Line => line.to_ascii_lowercase().contains(key),
                        Tag::Url => !key.is_empty() && row.url.to_ascii_lowercase().contains(key),
                    };
                    found != term.negative
                })
            })
    }
}

/// Audit rows may contain an operator's identity and an administrative
/// action. Filter by the stable suffix and redact before matching a search.
pub(super) fn audit(
    line: &str,
    admin: bool,
    actor: &str,
    allowed: &BTreeSet<String>,
    filter: &str,
) -> Option<String> {
    let mut parts = line.splitn(4, "  ");
    let stamp = parts.next()?;
    if !timestamp(stamp) {
        return None;
    }
    let label = parts.next()?;
    let by = parts.next()?;
    let action = parts.next()?;
    let key = label
        .strip_suffix(']')
        .and_then(|s| s.rsplit_once(" ["))
        .and_then(|(_, v)| v.split_once(' '))
        .and_then(|(typ, id)| {
            let kind = match typ {
                "Host" => "hosts",
                "Stream" => "streams",
                _ => return None,
            };
            Some(format!("{kind}:{id}"))
        });
    let scope = key.as_deref().unwrap_or(label);
    if !filter.is_empty() && filter != scope {
        return None;
    }
    if admin {
        return Some(line.into());
    }
    if !service(scope) || !allowed.contains(scope) {
        return None;
    }
    let name = if by == actor {
        "You"
    } else {
        "Another operator"
    };
    let action = if matches!(action, "Created" | "Deleted" | "Updated") {
        action
    } else {
        "Configuration change"
    };
    Some(format!("{stamp}  {label}  {name}  {action}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn search_mixed_country_orders_protocol_pairs_and_legacy_rows() -> Result<()> {
        let lines = [
            "2026-12-10T00:00:00Z http3-http2 Managed DE 192.0.2.1 GET 502 404 upstream https://example.test/Api/main.js",
            "2026-12-10T00:00:00Z Managed 192.0.2.2 🇺🇸 US GET 404 503 nginx https://example.test/de/502",
            "2026-12-10T00:00:00Z Managed 192.0.2.3 DE GET 200 502",
            "2026-12-10T00:00:00Z hosts:7 192.0.2.4 GET 500 42 https://example.test/legacy",
        ];
        let allowed = BTreeSet::from(["hosts:7".into()]);
        for (term, expected) in [
            ("5xx", "14"),
            ("5**", "14"),
            ("DE /api 5XX | us 404", "12"),
            ("-us -2**", "14"),
            ("502", "1"),
            ("http3", "1"),
            ("http2", ""),
            ("http3-http2", "1"),
            ("url:502", "2"),
            ("legacy 500", "4"),
            ("-API", "234"),
            ("-example | 502", "13"),
            ("DE -upstream", "3"),
            ("US 502 | DE 404", ""),
        ] {
            let filter = Search::parse(term)?;
            let mut selected = String::new();
            for (i, line) in lines.iter().enumerate() {
                let row = Fields::parse(line).ok_or("invalid log")?;
                assert!(row.authorized(&allowed, "hosts:7", Some("Managed"), false));
                assert!(!row.authorized(&allowed, "hosts:8", Some("Managed"), false));
                if filter.matches(&row, line) {
                    selected.push_str(&(i + 1).to_string())
                }
            }
            assert_eq!(selected, expected, "{term}");
        }
        for bad in ["-".into(), "a".repeat(257), "US ".repeat(17)] {
            assert!(Search::parse(&bad).is_err())
        }
        Ok(())
    }
    #[test]
    fn restrict_historical_changes_by_current_service_id_before_search() {
        let line = "2026-12-10T00:00:00Z  Old name [Host 3]  private  Reviewed NPM import";
        let allowed = BTreeSet::from(["hosts:3".into()]);
        assert_eq!(
            audit(line, false, "manager", &allowed, "").unwrap(),
            "2026-12-10T00:00:00Z  Old name [Host 3]  Another operator  Configuration change"
        );
        assert!(audit(line, false, "manager", &BTreeSet::new(), "").is_none());
        assert_eq!(
            audit(line, true, "root", &BTreeSet::new(), "hosts:3").as_deref(),
            Some(line)
        );
        assert!(audit(line, true, "root", &allowed, "streams:3").is_none());
    }
}
