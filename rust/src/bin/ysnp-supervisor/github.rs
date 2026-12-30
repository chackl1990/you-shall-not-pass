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

use serde::Serialize;
use serde_json::Value;
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    io::Read,
    os::unix::fs::OpenOptionsExt,
};
use ysnp::store::managed::now;
use zeroize::Zeroizing;
pub(super) const SECRET: &str = "/run/secrets/ysnp_github_token";
pub(super) struct Github {
    agent: ureq::Agent,
    token: Option<Zeroizing<String>>,
    quota: Cell<Quota>,
    assets: RefCell<BTreeMap<String, u64>>,
}
#[derive(Default, Copy, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Quota {
    pub remaining: Option<u64>,
    pub limit: Option<u64>,
    pub reset: Option<u64>,
    pub retry: Option<i64>,
    pub code: Option<u16>,
    pub raw: bool,
}
impl Quota {
    fn observe(&mut self, code: u16, headers: &http::HeaderMap, api: bool, at: i64) {
        let number = |key: &str| {
            headers
                .get(key)
                .and_then(|v| v.to_str().ok())
                .filter(|v| v.len() <= 10 && v.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|v| v.parse::<u64>().ok())
        };
        if api {
            self.remaining = number("x-ratelimit-remaining");
            self.limit = number("x-ratelimit-limit");
            self.reset = number("x-ratelimit-reset");
            self.retry = None;
            self.code = None;
            self.raw = false;
        }
        let exhausted = api && self.remaining == Some(0);
        if exhausted {
            self.retry = self.reset.map(|n| n as i64).filter(|n| *n > at)
        }
        if !matches!(code, 401 | 403 | 429) {
            return;
        }
        self.code = Some(code);
        self.raw = !api;
        let retry = number("retry-after")
            .map(|n| at.saturating_add(n as i64))
            .or_else(|| {
                headers
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .filter(|s| s.len() <= 64)
                    .and_then(|v| httpdate::parse_http_date(v).ok())
                    .and_then(|d| d.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| (d.as_secs() as i64).max(at))
            });
        if code == 429 || code == 403 && (exhausted || retry.is_some()) {
            self.retry = Some(
                retry
                    .unwrap_or_else(|| self.retry.unwrap_or(at + 60))
                    .max(self.retry.unwrap_or(0)),
            );
        }
    }
}

fn token() -> Result<Option<Zeroizing<String>>> {
    let file = match std::fs::File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(SECRET)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        _ => return Err("unavailable GitHub API token".into()),
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > 514 {
        return Err("invalid GitHub API secret".into());
    }
    let mut secret = Zeroizing::new(String::new());
    file.take(515).read_to_string(&mut secret)?;
    if secret.ends_with('\n') {
        secret.pop();
        if secret.ends_with('\r') {
            secret.pop();
        }
    }
    if !(1..=512).contains(&secret.len())
        || !secret
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err("invalid GitHub API secret".into());
    }
    Ok(Some(secret))
}

fn run_id(sha: &str, data: &Value) -> Result<u64> {
    let run = &data["workflow_runs"][0];
    if run["head_sha"] != sha
        || run["head_branch"] != "main"
        || run["event"] != "push"
        || run["path"] != ".github/workflows/rubytest.yml"
        || run["status"] != "completed"
        || run["conclusion"] != "success"
        || run["head_repository"]["full_name"] != REPO
    {
        return Err("release verification is missing".into());
    }
    run["id"]
        .as_u64()
        .filter(|n| *n > 0)
        .ok_or_else(|| "invalid run".into())
}
fn accepted(sha: &str, jobs: &Value) -> bool {
    jobs["jobs"].as_array().is_some_and(|jobs| {
        jobs.iter().any(|job| {
            job["name"] == "rubytest"
                && job["head_sha"] == sha
                && job["conclusion"] == "success"
                && job["steps"].as_array().is_some_and(|steps| {
                    steps.iter().any(|step| {
                        step["name"] == "Run Ruby tests" && step["conclusion"] == "success"
                    })
                })
        })
    })
}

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
        Ok(Self {
            agent: config.into(),
            token: token()?,
            quota: Cell::new(Quota::default()),
            assets: RefCell::new(BTreeMap::new()),
        })
    }

    pub(super) fn quota(&self) -> Quota {
        self.quota.get()
    }
    fn observe(&self, response: &Response<ureq::Body>, api: bool) {
        let mut value = self.quota.get();
        value.observe(response.status().as_u16(), response.headers(), api, now());
        self.quota.set(value);
    }
    // Only read-only REST requests, and only the fixed API host ever receives
    // an authorization header. Never forward a token on a redirect.
    fn get(&self, url: &str, accept: &str) -> Result<Response<ureq::Body>> {
        if !url.starts_with(&format!("https://api.github.com/repos/{REPO}/"))
            || self.quota.get().retry.is_some_and(|until| until > now())
        {
            return Err("lookup unavailable".into());
        }
        let mut request = self.agent.get(url).header("Accept", accept);
        if let Some(value) = self.token.as_deref() {
            let mut auth = http::HeaderValue::from_str(&format!("Bearer {value}"))?;
            auth.set_sensitive(true);
            request = request.header("Authorization", auth);
        }
        let response = request.call().map_err(|_| "GitHub API unavailable")?;
        self.observe(&response, true);
        Ok(response)
    }
    fn body(&self, url: &str) -> Result<Vec<u8>> {
        let mut response = self.get(url, "application/vnd.github+json")?;
        let mut body = Vec::new();
        copy_body(&mut response, &mut body, API_LIMIT)?;
        Ok(body)
    }
    fn api(&self, suffix: &str) -> Result<Value> {
        Ok(serde_json::from_slice(&self.body(&format!(
            "https://api.github.com/repos/{REPO}/{suffix}"
        ))?)?)
    }
    fn commit(&self, reference: &str) -> Result<String> {
        let mut object = self.api(&format!("git/ref/{reference}"))?["object"].take();
        for _ in 0..4 {
            if object["type"] != "tag" {
                break;
            }
            let sha = object["sha"]
                .as_str()
                .filter(|s| super::releases::commit_id(s))
                .ok_or("invalid annotated tag")?;
            object = self.api(&format!("git/tags/{sha}"))?["object"].take();
        }
        let sha = object["sha"]
            .as_str()
            .filter(|id| object["type"] == "commit" && super::releases::commit_id(id))
            .ok_or("missing commit")?;
        Ok(sha.to_owned())
    }
    fn tested(&self, sha: &str) -> Result<()> {
        if !super::releases::commit_id(sha) {
            return Err("invalid commit".into());
        }
        let runs = self.api(&format!(
            "actions/workflows/rubytest.yml/runs?branch=main&event=push&head_sha={sha}&per_page=1"
        ))?;
        let id = run_id(sha, &runs)?;
        if !accepted(
            sha,
            &self.api(&format!("actions/runs/{id}/jobs?filter=latest"))?,
        ) {
            return Err("unconfirmed release".into());
        }
        Ok(())
    }

    pub(super) fn resolve(
        &self,
        channel: &str,
        custom: Option<&str>,
        key: &ed25519_dalek::VerifyingKey,
    ) -> Result<super::Manifest> {
        // A main channel can select only an explicitly published and signed
        // build of that exact tip. A branch archive is not executable code.
        let tip = if channel == "main" && custom.is_none() {
            Some(self.commit("heads/main")?)
        } else {
            None
        };
        let main_tag = tip.as_ref().map(|sha| format!("main-{sha}"));
        let (source, tag) = if let Some(tag) = main_tag.as_deref() {
            ("custom", Some(tag))
        } else {
            (channel, custom)
        };
        let body = self.body(&endpoint(source, tag)?)?;
        let (tag, pre) = select(source, tag, &body)?;
        let release: Value = serde_json::from_slice(&body)?;
        let entry = if source == "prerelease" {
            release
                .as_array()
                .and_then(|list| {
                    list.iter()
                        .find(|r| r["tag_name"] == tag && !r["draft"].as_bool().unwrap_or(true))
                })
                .ok_or("missing release")?
        } else {
            &release
        };
        let sha = self.commit(&format!("tags/{tag}"))?;
        if tip.is_some_and(|id| id != sha) {
            return Err("main release has moved".into());
        }
        let prefix = format!("{}-", std::env::consts::ARCH);
        let mut assets = self.assets.borrow_mut();
        assets.clear();
        for row in entry["assets"].as_array().into_iter().flatten() {
            if let Some(file) = row["name"].as_str().and_then(|s| s.strip_prefix(&prefix)) {
                if !matches!(file, "manifest.sig" | "manifest.json")
                    && !super::FILES.contains(&file)
                {
                    continue;
                }
                let id = row["id"]
                    .as_u64()
                    .filter(|n| *n > 0)
                    .ok_or("missing asset id")?;
                if row["state"] != "uploaded" || assets.insert(file.to_owned(), id).is_some() {
                    return Err("ambiguous release asset".into());
                }
            }
        }
        if assets.len() != super::FILES.len() + 2 {
            return Err("missing release assets".into());
        }
        drop(assets);
        self.tested(&sha)?;
        let mut metadata = Vec::new();
        let mut sig = Vec::new();
        self.asset(&tag, "manifest.json", &mut metadata, 65536)?;
        self.asset(&tag, "manifest.sig", &mut sig, 64)?;
        let manifest = super::signed_bytes(&metadata, &sig, key)?;
        if manifest.commit != sha || manifest.tag != tag || manifest.prerelease != pre {
            return Err("release identity does not match".into());
        }
        Ok(manifest)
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
        let id = self
            .assets
            .borrow()
            .get(name)
            .copied()
            .ok_or("release asset missing")?;
        let mut response = self.get(
            &format!("https://api.github.com/repos/{REPO}/releases/assets/{id}"),
            "application/octet-stream",
        )?;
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
                .agent
                .get(url)
                .call()
                .map_err(|_| "GitHub asset download failed")?;
            self.observe(&response, false);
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

#[test]
fn existing_workflow_must_match_exact_repository_event_job_and_step() -> Result<()> {
    use serde_json::json;
    let sha = "f".repeat(40);
    let mut runs = json!({"workflow_runs":[{"id":11,"event":"push","head_sha":sha,"head_branch":"main",
        "path":".github/workflows/rubytest.yml","status":"completed","conclusion":"success","head_repository":{"full_name":REPO}}]});
    assert_eq!(run_id(&sha, &runs)?, 11);
    assert!(run_id(&"e".repeat(40), &runs).is_err());
    runs["workflow_runs"][0]["event"] = json!("workflow_dispatch");
    assert!(run_id(&sha, &runs).is_err());
    let mut jobs = json!({"jobs":[{"name":"rubytest","head_sha":sha,"conclusion":"success","steps":[{"name":"Run Ruby tests","conclusion":"success"}]}]});
    assert!(accepted(&sha, &jobs));
    jobs["jobs"][0]["steps"][0]["conclusion"] = json!("skipped");
    assert!(!accepted(&sha, &jobs));
    Ok(())
}
#[test]
fn respect_quota_reset_and_retry_headers() {
    let mut headers = http::HeaderMap::new();
    let mut q = Quota::default();
    q.observe(403, &headers, true, 100);
    assert_eq!(q.retry, None);
    q.observe(429, &headers, true, 100);
    assert_eq!(q.retry, Some(160));
    headers.insert("retry-after", "30".parse().unwrap());
    headers.insert("x-ratelimit-remaining", "0".parse().unwrap());
    headers.insert("x-ratelimit-reset", "200".parse().unwrap());
    q.observe(403, &headers, true, 100);
    assert_eq!(q.retry, Some(200));
    headers.insert("retry-after", "250".parse().unwrap());
    q.observe(429, &headers, false, 100);
    assert_eq!(q.retry, Some(350));
    assert!(q.raw)
}
