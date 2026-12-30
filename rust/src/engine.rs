// The verified image builder supplies the baseline. Never learn it from
// the executable being checked on first launch or after a restart.
use crate::Result;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

pub const ANGIE: &str = "/usr/sbin/angie-debug";
pub const MODULE: &str = "/usr/lib/angie/modules/ngx_http_headers_more_filter_module-debug.so";
const ASSETS: [&str; 2] = [ANGIE, MODULE];

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum Slot {
    Image,
    A,
    B,
}
impl Slot {
    pub fn paths(self) -> [&'static str; 2] {
        match self {
            Self::Image => ASSETS,
            Self::A => ["/run/engine/a/angie-debug", "/run/engine/a/headers.so"],
            Self::B => ["/run/engine/b/angie-debug", "/run/engine/b/headers.so"],
        }
    }
    pub fn config(self) -> &'static str {
        match self {
            Self::Image => "/etc/angie/ysnp.conf",
            Self::A => "/etc/angie/ysnp-a.conf",
            Self::B => "/etc/angie/ysnp-b.conf",
        }
    }
}
pub struct Baseline([String; 2]);

impl Baseline {
    pub fn from_image() -> Result<Self> {
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open("/etc/ysnp/angie.sha256")?;
        let meta = file.metadata()?;
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatvfs(file.as_raw_fd(), &mut stat) } < 0 {
            return Err(io::Error::last_os_error().into());
        }
        if stat.f_flag & libc::ST_RDONLY == 0
            || !meta.is_file()
            || meta.uid() != 0
            || meta.mode() & 0o222 != 0
            || meta.len() > 512
        {
            return Err("untrusted Angie baseline".into());
        }
        let mut text = String::new();
        file.take(513).read_to_string(&mut text)?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut hashes = [String::new(), String::new()];
        let mut lines = text.lines();
        for (hash, path) in hashes.iter_mut().zip(ASSETS) {
            let (digest, name) = lines
                .next()
                .and_then(|line| line.split_once("  "))
                .ok_or("missing Angie digest")?;
            if name != path || digest.len() != 64 || !digest.bytes().all(|v| v.is_ascii_hexdigit())
            {
                return Err("invalid Angie baseline".into());
            }
            hash.push_str(digest);
        }
        if lines.next().is_some() {
            return Err("unexpected Angie baseline entry".into());
        }
        Ok(Self(hashes))
    }

    pub fn verify(&self) -> Result<()> {
        self.verify_slot(Slot::Image)
    }
    pub fn verify_slot(&self, slot: Slot) -> Result<()> {
        self.verify_files(Path::new("/"), slot.paths())
    }
    #[cfg(test)]
    fn verify_in(&self, root: &Path) -> Result<()> {
        self.verify_files(root, ASSETS)
    }
    fn verify_files(&self, root: &Path, files: [&str; 2]) -> Result<()> {
        for (expected, path) in self.0.iter().zip(files) {
            let mut sha = Sha256::new();
            let mut input = File::options()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(root.join(&path[1..]))?;
            io::copy(&mut input, &mut sha)?;
            if format!("{:x}", sha.finalize()) != *expected {
                return Err("Angie executable or module integrity check failed".into());
            }
        }
        Ok(())
    }
}

#[test]
fn upgrade_requires_the_matching_pair_and_baseline() -> Result<()> {
    use std::fs;
    let dir = std::env::temp_dir().join(format!("ysnp-engine-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let stage = |rev: u8| -> Result<Baseline> {
        let mut text = String::new();
        for path in ASSETS {
            let file = dir.join(&path[1..]);
            fs::create_dir_all(file.parent().unwrap())?;
            let bytes = format!("{path}-{rev}");
            fs::write(file, &bytes)?;
            text.push_str(&format!("{:x}  {path}\n", Sha256::digest(&bytes)));
        }
        assert!(Baseline::parse(&text.replace(MODULE, ANGIE)).is_err());
        assert!(Baseline::parse(&(text.clone() + &text)).is_err());
        Baseline::parse(&text)
    };
    let old = stage(1)?;
    old.verify_in(&dir)?;
    let current = stage(2)?;
    assert!(old.verify_in(&dir).is_err());
    current.verify_in(&dir)?;
    fs::write(dir.join(&MODULE[1..]), format!("{MODULE}-1"))?;
    assert!(current.verify_in(&dir).is_err());
    fs::remove_dir_all(dir)?;
    Ok(())
}
