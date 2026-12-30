//! Transport for public release assets. All channel URLs are assembled here.
//! The caller verifies the signed manifest and every file before activation.
use super::REPO;
use serde::Deserialize;
use std::io::{self, Write};
use std::time::Duration;
use ureq::http::{Response, Uri};
use ysnp::Result;

const API_LIMIT: u64 = 8 * 1024 * 1024;
// GitHub's immutable numeric ID for chackl1990/you-shall-not-pass.
// Refuse CDN redirects to releases belonging to a different repository.
const ASSET_PATH: &str = "/github-production-release-asset/1505968865/";

pub(super) struct Github(ureq::Agent);

pub(super) use ysnp::valid_tag;

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    published_at: Option<String>,
}
impl Release {
    fn published(&self) -> bool {
        // GitHub API timestamps are UTC YYYY-MM-DDTHH:MM:SSZ and sort lexically.
        !self.draft
            && self.published_at.as_ref().is_some_and(|s| {
                s.len() == 20
                    && s.bytes().zip(b"0000-00-00T00:00:00Z").all(|(a, &b)| {
                        if b == b'0' {
                            a.is_ascii_digit()
                        } else {
                            a == b
                        }
                    })
            })
    }
}

fn endpoint(channel: &str, custom: Option<&str>) -> Result<String> {
    let suffix = match (channel, custom) {
        ("release", None) => "releases/latest".to_owned(),
        ("prerelease", None) => "releases?per_page=100".to_owned(),
        ("custom", Some(tag)) if valid_tag(tag) => format!("releases/tags/{tag}"),
        _ => return Err("invalid release channel or tag".into()),
    };
    Ok(format!("https://api.github.com/repos/{REPO}/{suffix}"))
}

fn select(channel: &str, custom: Option<&str>, body: &[u8]) -> Result<(String, bool)> {
    const NONE: &str = "no matching published release";
    let release = if channel == "prerelease" {
        let releases: Vec<Release> = serde_json::from_slice(body)?;
        releases
            .into_iter()
            .filter(|r| r.prerelease && r.published())
            .max_by(|a, b| a.published_at.cmp(&b.published_at))
            .ok_or(NONE)?
    } else {
        serde_json::from_slice(body)?
    };
    if !valid_tag(&release.tag_name)
        || !release.published()
        || !match channel {
            "custom" => Some(release.tag_name.as_str()) == custom,
            "release" => !release.prerelease,
            "prerelease" => release.prerelease,
            _ => false,
        }
    {
        return Err(NONE.into());
    }
    Ok((release.tag_name, release.prerelease))
}

fn cdn_url(location: &str) -> Result<Uri> {
    const DENIED: &str = "untrusted release asset redirect";
    if location.len() > 16384 || location.contains(['#', '\\']) {
        return Err(DENIED.into());
    }
    let uri = location.parse::<Uri>().map_err(|_| DENIED)?;
    if uri.scheme_str() != Some("https")
        || !matches!(
            uri.authority().map(|a| a.as_str()),
            Some("release-assets.githubusercontent.com" | "objects.githubusercontent.com")
        )
        || !uri.path().strip_prefix(ASSET_PATH).is_some_and(|name| {
            !name.is_empty() && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
    {
        return Err(DENIED.into());
    }
    Ok(uri)
}

fn copy_body(
    response: &mut Response<ureq::Body>,
    output: &mut dyn Write,
    limit: u64,
) -> Result<()> {
    if response.status() != 200 {
        return Err(format!("GitHub returned HTTP {}", response.status().as_u16()).into());
    }
    let declared = response
        .headers()
        .get("content-length")
        .map(|v| {
            v.to_str()
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or("invalid release size")
        })
        .transpose()?;
    if declared.is_some_and(|n| n == 0 || n > limit) {
        return Err("release file outside size limit".into());
    }
    let mut reader = response.body_mut().with_config().limit(limit).reader();
    let n = io::copy(&mut reader, output)
        .map_err(|_| "release download failed or exceeded its limit")?;
    if n == 0 || declared.is_some_and(|size| size != n) {
        return Err("incomplete release file".into());
    }
    Ok(())
}

impl Github {
    pub(super) fn new() -> Result<Self> {
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            let _ = rustls::crypto::ring::default_provider().install_default();
        }
        let config = ureq::Agent::config_builder()
            .proxy(None)
            .https_only(true)
            .max_redirects(0)
            .http_status_as_error(false)
            .max_response_header_size(32768)
            .timeout_connect(Some(Duration::from_secs(8)))
            .timeout_recv_response(Some(Duration::from_secs(20)))
            .timeout_global(Some(Duration::from_secs(120)))
            .user_agent("YouShallNotPass-Update")
            .build();
        Ok(Self(config.into()))
    }

    pub(super) fn resolve(&self, channel: &str, custom: Option<&str>) -> Result<(String, bool)> {
        let url = endpoint(channel, custom)?;
        let mut response = self
            .0
            .get(url)
            .header("Accept", "application/vnd.github+json")
            .call()
            .map_err(|_| "GitHub release lookup failed")?;
        let mut body = Vec::new();
        copy_body(&mut response, &mut body, API_LIMIT)?;
        select(channel, custom, &body)
    }

    pub(super) fn asset(
        &self,
        tag: &str,
        name: &str,
        output: &mut dyn Write,
        limit: u64,
    ) -> Result<()> {
        if !valid_tag(tag) || !valid_tag(name) || limit == 0 || limit > 64 * 1024 * 1024 {
            return Err("invalid release download parameters".into());
        }
        let arch = std::env::consts::ARCH;
        let url = format!("https://github.com/{REPO}/releases/download/{tag}/{arch}-{name}");
        let mut response = self
            .0
            .get(url)
            .call()
            .map_err(|_| "GitHub release download failed")?;
        if matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
            let mut locations = response.headers().get_all("location").iter();
            let url = cdn_url(
                locations
                    .next()
                    .and_then(|h| h.to_str().ok())
                    .ok_or("missing asset redirect")?,
            )?;
            if locations.next().is_some() {
                return Err("ambiguous asset redirect".into());
            }
            // A fresh anonymous request, with no inherited headers or credentials.
            // Never propagate transport errors containing temporary signed URLs.
            response = self
                .0
                .get(url)
                .call()
                .map_err(|_| "GitHub asset download failed")?;
        }
        copy_body(&mut response, output, limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn published_channels_and_exact_tag() -> Result<()> {
        let stable = json!({"tag_name":"v1.0.0","draft":false,"prerelease":false,"published_at":"2026-03-01T10:00:00Z"});
        let preview = json!({"tag_name":"v1.1.0-rc.2","draft":false,"prerelease":true,"published_at":"2026-02-01T10:00:00Z"});
        let old = json!({"tag_name":"v1.1.0-rc.1","draft":false,"prerelease":true,"published_at":"2026-01-01T10:00:00Z"});
        let draft = json!({"tag_name":"dev","draft":true,"prerelease":true,"published_at":"2026-04-01T10:00:00Z"});
        let empty = json!({"tag_name":"test","draft":false,"prerelease":true,"published_at":null});
        assert_eq!(
            select("release", None, &serde_json::to_vec(&stable)?)?,
            ("v1.0.0".to_string(), false)
        );
        assert!(select("release", None, &serde_json::to_vec(&preview)?).is_err());
        assert_eq!(
            select(
                "prerelease",
                None,
                &serde_json::to_vec(&json!([stable, preview, draft, old, empty]))?
            )?,
            ("v1.1.0-rc.2".to_string(), true)
        );
        assert_eq!(
            select(
                "custom",
                Some("v1.1.0-rc.2"),
                &serde_json::to_vec(&preview)?
            )?,
            ("v1.1.0-rc.2".to_string(), true)
        );
        for row in [stable, draft, empty] {
            assert!(select("custom", Some("v1.1.0-rc.2"), &serde_json::to_vec(&row)?).is_err());
        }
        assert!(select("prerelease", None, b"[]").is_err());
        assert!(endpoint("main", None).is_err());
        assert!(endpoint("release", Some("v1")).is_err());
        for tag in [
            "",
            "..",
            "tag..x",
            "../v1",
            "v1?x",
            "v1%2F",
            "tag/other",
            "v1#tag",
            "v1\n",
        ] {
            assert!(endpoint("custom", Some(tag)).is_err());
        }
        Ok(())
    }
    #[test]
    fn strict_redirects_and_limits() -> Result<()> {
        let host = "release-assets.githubusercontent.com";
        let url = format!("https://{host}{ASSET_PATH}123a-bc?token=redacted");
        assert!(cdn_url(&url).is_ok());
        for target in [
            url.replace("https:", "http:"),
            url.replace(host, "github.com"),
            url.replace(host, &format!("{host}.invalid")),
            url.replace(host, &format!("user@{host}")),
            url.replace(host, &format!("{host}:8443")),
            url.replace(ASSET_PATH, "/github-production-release-asset/123/"),
            url.replace("123a-bc", "../unsafe"),
        ] {
            let error = cdn_url(&target).unwrap_err();
            assert!(!error.to_string().contains("redacted"));
        }
        let mut out = Vec::new();
        for (limit, ok) in [(3, true), (2, false)] {
            out.clear();
            let mut response = Response::new(ureq::Body::builder().data(b"abc"));
            assert_eq!(copy_body(&mut response, &mut out, limit).is_ok(), ok);
            assert!(out.len() <= limit as usize);
        }
        Ok(())
    }
}
