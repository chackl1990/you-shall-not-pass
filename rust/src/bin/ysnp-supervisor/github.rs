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
struct Client {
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

pub(super) use ysnp::valid_tag;

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    published_at: Option<String>,
    #[serde(default)]
    assets: Vec<Value>,
}
impl Release {
    fn update_assets(&self) -> Result<BTreeMap<String, u64>> {
        let prefix = format!("{}-", std::env::consts::ARCH);
        let mut assets = BTreeMap::new();
        for row in &self.assets {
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
        Ok(assets)
    }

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

// Tags may omit trailing zero components (v2, 2.8-rc1). Build metadata
// never establishes a newer version. Non-version tags use commit ancestry.
pub(super) fn version(tag: &str) -> Option<semver::Version> {
    let tag = tag.strip_prefix(['v', 'V']).unwrap_or(tag);
    let (core, suffix) = tag.split_at(tag.find(['-', '+']).unwrap_or(tag.len()));
    let padding = match core.matches('.').count() {
        0 => ".0.0",
        1 => ".0",
        2 => "",
        _ => return None,
    };
    let mut version = semver::Version::parse(&format!("{core}{padding}{suffix}")).ok()?;
    version.build = semver::BuildMetadata::EMPTY;
    Some(version)
}

fn select(channel: &str, custom: Option<&str>, body: &[u8]) -> Result<Release> {
    const NONE: &str = "no matching published release";
    let release = if channel == "prerelease" {
        let releases: Vec<Release> = serde_json::from_slice(body)?;
        releases
            .into_iter()
            .filter(|r| r.prerelease && r.published() && valid_tag(&r.tag_name))
            .max_by_key(|r| (version(&r.tag_name), r.published_at.clone()))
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
    Ok(release)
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

// Compare immutable commit IDs, never mutable branch names, publication
// dates or the lexical order of hashes.
fn ahead(base: &str, comparison: &Value) -> Result<bool> {
    if comparison["base_commit"]["sha"] != base {
        return Err("unconfirmed comparison base".into());
    }
    match comparison["status"].as_str() {
        Some("ahead")
            if comparison["merge_base_commit"]["sha"] == base
                && comparison["ahead_by"].as_u64().is_some_and(|n| n > 0)
                && comparison["behind_by"] == 0 =>
        {
            Ok(true)
        }
        Some("behind" | "identical" | "diverged") => Ok(false),
        _ => Err("invalid commit comparison".into()),
    }
}

impl Client {
    fn new(token: Option<Zeroizing<String>>) -> Result<Self> {
        ysnp::tls_provider();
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
            token,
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
    pub(super) fn newer(&self, base: &str, target: &str) -> Result<bool> {
        if !super::releases::commit_id(base) || !super::releases::commit_id(target) {
            return Err("missing update revision".into());
        }
        if base == target {
            return Ok(false);
        }
        ahead(
            base,
            &self.api(&format!("compare/{base}...{target}?per_page=1"))?,
        )
    }

    pub(super) fn resolve(
        &self,
        channel: &str,
        custom: Option<&str>,
        key: &ed25519_dalek::VerifyingKey,
    ) -> Result<super::Manifest> {
        let body = self.body(&endpoint(channel, custom)?)?;
        let release = select(channel, custom, &body)?;
        let tag = &release.tag_name;
        let sha = self.commit(&format!("tags/{tag}"))?;
        // A release carries its own signed commit and file hashes. No Actions
        // history or workflow permissions are required on the installation.
        self.assets.replace(release.update_assets()?);
        let mut metadata = Vec::new();
        let mut sig = Vec::new();
        self.asset(tag, "manifest.json", &mut metadata, 65536)?;
        self.asset(tag, "manifest.sig", &mut sig, 64)?;
        let manifest = super::signed_bytes(&metadata, &sig, key)?;
        if manifest.commit != sha
            || manifest.tag != release.tag_name
            || manifest.prerelease != release.prerelease
        {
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

// Each helper handles a single bounded request. The token travels only
// through the anonymous input pipe. Package bytes stream directly into the
// existing signed staging path, never into a coordinator-sized buffer.
#[derive(Serialize, Deserialize)]
enum Job {
    Resolve(String, Option<String>),
    Ahead(String, String),
    Asset(String, String, u64, u64),
}

pub(super) fn fetch() -> Result<()> {
    use ed25519_dalek::pkcs8::DecodePublicKey;
    if unsafe {
        libc::geteuid() != super::update_sandbox::FETCH_UID
            || libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1
    } {
        return Err("isolated update client required".into());
    }
    let mut input = Zeroizing::new(Vec::new());
    io::stdin().take(4097).read_to_end(&mut input)?;
    if input.len() > 4096 {
        return Err("invalid update request".into());
    }
    let (job, secret): (Job, Option<String>) = serde_json::from_slice(&input)?;
    let client = Client::new(secret.map(Zeroizing::new))?;
    let result = match job {
        Job::Resolve(channel, tag) => {
            let key = ed25519_dalek::VerifyingKey::from_public_key_pem(super::KEY)?;
            client
                .resolve(&channel, tag.as_deref(), &key)
                .ok()
                .map(|m| serde_json::json!([m, client.assets.borrow().clone()]))
        }
        Job::Ahead(base, target) => client.newer(&base, &target).ok().map(Value::Bool),
        Job::Asset(tag, name, id, limit) => {
            client.assets.borrow_mut().insert(name.clone(), id);
            return client.asset(&tag, &name, &mut io::stdout().lock(), limit);
        }
    };
    serde_json::to_writer(io::stdout().lock(), &(client.quota(), result))?;
    Ok(())
}

pub(super) struct Github {
    token: Option<Zeroizing<String>>,
    quota: Cell<Quota>,
    assets: RefCell<BTreeMap<String, u64>>,
}

impl Github {
    pub(super) fn new() -> Result<Self> {
        Ok(Self {
            token: token()?,
            quota: Cell::default(),
            assets: RefCell::default(),
        })
    }
    pub(super) fn quota(&self) -> Quota {
        self.quota.get()
    }
    fn run(&self, job: Job, out: &mut dyn Write, limit: u64) -> Result<()> {
        use std::process::Stdio;
        let input = Zeroizing::new(serde_json::to_vec(&(job, self.token.as_deref()))?);
        let mut child = super::update_sandbox::github()?
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let sent = child.stdin.take().ok_or("missing input")?.write_all(&input);
        let copied = io::copy(
            &mut child.stdout.take().ok_or("missing output")?.take(limit + 1),
            out,
        );
        let status = child.wait()?;
        sent?;
        if !status.success() || !(1..=limit).contains(&copied?) {
            return Err("isolated release fetch failed".into());
        }
        Ok(())
    }
    fn query<T: serde::de::DeserializeOwned>(&self, job: Job) -> Result<T> {
        let mut bytes = Vec::new();
        self.run(job, &mut bytes, 65536)?;
        let (quota, answer): (Quota, Option<T>) = serde_json::from_slice(&bytes)?;
        self.quota.set(quota);
        answer.ok_or_else(|| "release check unavailable".into())
    }
    pub(super) fn resolve(
        &self,
        channel: &str,
        custom: Option<&str>,
        _key: &ed25519_dalek::VerifyingKey,
    ) -> Result<super::Manifest> {
        let (manifest, assets) =
            self.query(Job::Resolve(channel.into(), custom.map(str::to_owned)))?;
        self.assets.replace(assets);
        Ok(manifest)
    }
    pub(super) fn newer(&self, base: &str, target: &str) -> Result<bool> {
        self.query(Job::Ahead(base.into(), target.into()))
    }
    pub(super) fn asset(
        &self,
        tag: &str,
        name: &str,
        out: &mut dyn Write,
        limit: u64,
    ) -> Result<()> {
        let id = self
            .assets
            .borrow()
            .get(name)
            .copied()
            .ok_or("missing release asset")?;
        self.run(Job::Asset(tag.into(), name.into(), id, limit), out, limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn comparison_needs_an_unambiguous_descendant() -> Result<()> {
        let base = "a".repeat(40);
        let mut data = json!({"status":"ahead","base_commit":{"sha":base},
            "merge_base_commit":{"sha":base},"ahead_by":1,"behind_by":0});
        assert!(ahead(&base, &data)?);
        assert!(ahead(&"b".repeat(40), &data).is_err());
        for status in ["identical", "diverged", "behind"] {
            data["status"] = json!(status);
            assert!(!ahead(&base, &data)?);
        }
        data["status"] = json!("ahead");
        data["behind_by"] = json!(1);
        assert!(ahead(&base, &data).is_err());
        data["behind_by"] = json!(0);
        data["merge_base_commit"] = Value::Null;
        assert!(ahead(&base, &data).is_err());
        assert!(ahead(&base, &json!({})).is_err());
        Ok(())
    }

    #[test]
    fn versions_ignore_build_metadata_and_release_publication_order() -> Result<()> {
        assert_eq!(version("v2"), version("2.0.0+build.5"));
        assert!(version("2.10") > version("2.8"));
        assert!(version("2.8-rc.10") > version("v2.8.0-rc.2"));
        assert!(version("v2.8") > version("v2.8.0-rc.10"));
        assert!(version("main-0123456789").is_none());
        let releases = json!([
            {"tag_name":"v3.0.0-rc.2","draft":false,"prerelease":true,"published_at":"2026-03-01T10:00:00Z"},
            {"tag_name":"v3.0.0-rc.10","draft":false,"prerelease":true,"published_at":"2026-02-01T10:00:00Z"}
        ]);
        assert_eq!(
            select("prerelease", None, &serde_json::to_vec(&releases)?)?.tag_name,
            "v3.0.0-rc.10"
        );
        Ok(())
    }

    #[test]
    fn published_channels_and_exact_tag() -> Result<()> {
        let select = |channel, custom, body: &[u8]| {
            super::select(channel, custom, body).map(|r| (r.tag_name, r.prerelease))
        };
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
    fn only_a_complete_unambiguous_platform_can_be_staged() -> Result<()> {
        let arch = std::env::consts::ARCH;
        let mut release = Release {
            tag_name: "v1.0.0".into(),
            draft: false,
            prerelease: false,
            published_at: Some("2026-03-01T10:00:00Z".into()),
            assets: vec![
                json!({"name":"ysnp-v1.0.0-linux-amd64-bin.tar.gz"}),
                json!({"name":"SHA256SUMS.sigstore.json"}),
                json!({"name":"other-manifest.sig"}),
            ],
        };
        for (i, name) in super::super::FILES
            .iter()
            .copied()
            .chain(["manifest.json", "manifest.sig"])
            .enumerate()
        {
            assert!(release.update_assets().is_err());
            release
                .assets
                .push(json!({"name":format!("{arch}-{name}"),"id":i+1,"state":"uploaded"}));
        }
        let assets = release.update_assets()?;
        assert_eq!(assets.len(), 7);
        assert_eq!(assets["manifest.sig"], 7);
        let last = release.assets.last().unwrap().clone();
        release.assets.push(last);
        assert!(release.update_assets().is_err());
        release.assets.pop();
        release.assets.last_mut().unwrap()["state"] = json!("new");
        assert!(release.update_assets().is_err());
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
