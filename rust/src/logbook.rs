//! Recent access events live in tmpfs, separate from the durable hourly totals.
use crate::Result;
use serde_json::Value;
use std::{
    fs::File,
    io::{BufRead, BufReader, ErrorKind, Read},
    os::unix::fs::OpenOptionsExt,
};
pub const EVENTS: &str = "/run/ysnp-jobs/http.log";
pub const MAX_BYTES: u64 = 4 * 1024 * 1024;
pub fn recent_http() -> Result<Vec<Value>> {
    let file = match File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(EVENTS)
    {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(e.into()),
    };
    if !file.metadata()?.is_file() {
        return Err("invalid log".into());
    }
    let mut out = Vec::new();
    for line in BufReader::new(file.take(MAX_BYTES)).lines() {
        let line = line?;
        if line.len() <= 4096
            && let Ok(v) = serde_json::from_str::<Value>(&line)
            && v.is_object()
        {
            out.push(v);
        }
    }
    out.reverse();
    Ok(out)
}
