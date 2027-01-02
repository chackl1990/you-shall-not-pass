//! Persistent, local counters for the preview console only. This file is
//! independent of the read-only installation database and the update volume.
use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use std::{
    fs::OpenOptions,
    io::ErrorKind,
    net::IpAddr,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use ysnp::{Result, access};

const DIRECTORY: &str = "/var/lib/ysnp-console";
const FILE: &str = "attempts.sqlite";

pub(super) struct Locks(pub(super) Connection);

fn private_file(m: std::fs::Metadata, uid: u32, gid: u32) -> Result<()> {
    if !m.is_file()
        || m.uid() != uid
        || m.gid() != gid
        || m.nlink() != 1
        || m.mode() & 0o7777 != 0o600
    {
        return Err("unsafe console lock file".into());
    }
    Ok(())
}

impl Locks {
    /// The console owns its writable replay state. Loading an older source
    /// snapshot must never roll a locally consumed time step backwards.
    pub(super) fn restore_codes(&mut self, floors: &[(String, i64)]) -> Result<()> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS used_codes(key TEXT PRIMARY KEY,at INTEGER NOT NULL)",
        )?;
        for (key, at) in floors {
            tx.execute(
                "INSERT INTO used_codes(key,at) VALUES(?1,?2)
                 ON CONFLICT(key) DO UPDATE SET at=excluded.at WHERE used_codes.at<excluded.at",
                (key, at),
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub(super) fn blocked_peer(&self, peer: IpAddr) -> Result<bool> {
        Ok(self
            .0
            .prepare_cached(
                "SELECT EXISTS(SELECT 1 FROM records WHERE kind='locks'
             AND json_extract(payload,'$.scope')='admin'
             AND json_extract(payload,'$.type')='soft'
             AND json_extract(payload,'$.rule') IN (?1,?2))",
            )?
            .query_row(covering(peer)?, |r| r.get(0))?)
    }

    // Whitelists are immutable snapshot policy. Never save them as local
    // exceptions that could survive a later, more restrictive snapshot.
    pub(super) fn admin_attempt(
        &mut self,
        peer: IpAddr,
        verified: bool,
        white: bool,
    ) -> Result<bool> {
        if !white {
            return self.attempt(peer, verified);
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let ip = peer.to_canonical().to_string();
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if verified {
            tx.execute(
                "DELETE FROM failed_attempts WHERE scope='admin' AND ip=?1",
                [&ip],
            )?;
        }
        let record =
            serde_json::json!({"scope":"admin","ip":ip,"success":verified,"setup":false,"at":now});
        tx.execute(
            "INSERT INTO records(kind,payload,updated) VALUES('login_logs',?1,?2)",
            (record.to_string(), now),
        )?;
        tx.commit()?;
        Ok(verified)
    }

    pub(super) fn open() -> Result<Self> {
        Self::open_at(Path::new(DIRECTORY), 110, 110)
    }

    pub(super) fn open_at(dir: &Path, uid: u32, gid: u32) -> Result<Self> {
        let m = dir.symlink_metadata()?;
        if !m.is_dir()
            || m.uid() != uid
            || m.gid() != gid
            || m.mode() & 0o7777 != 0o700
            || dir.canonicalize()? != dir
            || unsafe { libc::geteuid() } != uid
            || unsafe { libc::getegid() } != gid
        {
            return Err("private console volume required".into());
        }
        let path = dir.join(FILE);
        // Never follow a symlink or change ownership or mode on an existing
        // volume. SQLite's rollback and WAL companions are private files too.
        for suffix in ["-journal", "-wal", "-shm"] {
            let sidecar = dir.join(format!("{FILE}{suffix}"));
            match sidecar.symlink_metadata() {
                Ok(m) => private_file(m, uid, gid)?,
                Err(e) if e.kind() == ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
        }
        match OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
        {
            Ok(_) => (),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e.into()),
        }
        private_file(path.symlink_metadata()?, uid, gid)?;
        let mut db = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_NOFOLLOW
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        db.busy_timeout(Duration::from_secs(2))?;
        db.execute_batch(
            "PRAGMA trusted_schema=OFF;
             PRAGMA temp_store=MEMORY;
             PRAGMA synchronous=FULL;
             PRAGMA cache_size=-384;",
        )?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Trim once per 64 inserts, including intervening lock records. The
        // audit history retains at most 1,985 + 63 rows. Never expire locks.
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS records(
               id INTEGER PRIMARY KEY, kind TEXT NOT NULL, payload TEXT NOT NULL, updated INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS records_by_kind ON records(kind,id);
             CREATE INDEX IF NOT EXISTS locks_by_scope_rule ON records(
                kind,json_extract(payload,'$.scope'),json_extract(payload,'$.rule'))
                WHERE kind='locks';
             CREATE TABLE IF NOT EXISTS failed_attempts(
               scope TEXT NOT NULL, ip TEXT NOT NULL, attempts INTEGER NOT NULL CHECK(attempts BETWEEN 1 AND 4),
               PRIMARY KEY(scope,ip)
             );
             CREATE TRIGGER IF NOT EXISTS trim_logins AFTER INSERT ON records
             WHEN NEW.id % 64 = 0 BEGIN
               DELETE FROM records WHERE kind='login_logs' AND id <= (
                 SELECT id FROM records WHERE kind='login_logs' ORDER BY id DESC LIMIT 1 OFFSET 1985
               );
             END;",
        )?;
        tx.commit()?;
        Ok(Self(db))
    }

    pub(super) fn attempt(&mut self, peer: IpAddr, verified: bool) -> Result<bool> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_secs()
            .try_into()?;
        Ok(access::record_attempt(
            &mut self.0,
            "admin",
            &peer.to_string(),
            verified,
            false,
            now,
        )?
        .accepted)
    }

    // Keyset pagination stays stable while new login events arrive. Keep
    // raw JSON, other scopes and any non-automatic restrictions private.
    pub(super) fn activity(
        &self,
        locks: bool,
        before: i64,
    ) -> Result<Vec<super::ui::ConsoleEntry>> {
        let sql = if locks {
            "SELECT id, json_extract(payload,'$.rule'), updated, 0
             FROM records WHERE kind='locks' AND id < ?1 AND json_extract(payload,'$.scope')='admin'
             AND json_extract(payload,'$.type')='soft' AND json_type(payload,'$.automatic')='true'
             ORDER BY id DESC LIMIT 101"
        } else {
            "SELECT id, json_extract(payload,'$.ip'), updated, json_extract(payload,'$.success')
             FROM records WHERE kind='login_logs' AND id < ?1 AND json_extract(payload,'$.scope')='admin'
             ORDER BY id DESC LIMIT 101"
        };
        let mut stmt = self.0.prepare_cached(sql)?;
        let mut rows = stmt.query([before])?;
        let mut result = Vec::new();
        while let Some(row) = rows.next()? {
            result.push(super::ui::ConsoleEntry {
                id: row.get(0)?,
                ip: canonical(row.get_ref(1)?.as_str()?)?,
                at: row.get(2)?,
                success: row.get(3)?,
            });
        }
        Ok(result)
    }

    pub(super) fn unlock_id(&mut self, id: i64) -> Result<bool> {
        use rusqlite::OptionalExtension;
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let rule:Option<String> = tx.query_row(
            "DELETE FROM records WHERE id=?1 AND kind='locks' AND json_extract(payload,'$.scope')='admin'
             AND json_extract(payload,'$.type')='soft' AND json_type(payload,'$.automatic')='true'
             RETURNING json_extract(payload,'$.rule')", [id], |r|r.get(0)).optional()?;
        let Some(rule) = rule else {
            return Ok(false);
        };
        tx.execute(
            "DELETE FROM failed_attempts WHERE scope='admin' AND ip=?1",
            [canonical(&rule)?],
        )?;
        tx.commit()?;
        Ok(true)
    }

    pub(super) fn blocked(&self) -> Result<Vec<String>> {
        self.blocked_scope("admin")
    }
    pub(super) fn blocked_scope(&self, scope: &str) -> Result<Vec<String>> {
        let mut query = self.0.prepare(
            "SELECT json_extract(payload,'$.rule') FROM records
             WHERE kind='locks' AND json_extract(payload,'$.scope')=?1
               AND json_extract(payload,'$.type')='soft' AND json_type(payload,'$.automatic')='true'",
        )?;
        let mut addresses = Vec::new();
        let mut rows = query.query([scope])?;
        while let Some(row) = rows.next()? {
            addresses.push(canonical(row.get_ref(0)?.as_str()?)?);
        }
        addresses.sort_unstable();
        addresses.dedup();
        Ok(addresses)
    }

    pub(super) fn unblock(&mut self, ip: &str) -> Result<bool> {
        self.unblock_scope("admin", ip)
    }
    pub(super) fn unblock_scope(&mut self, scope: &str, ip: &str) -> Result<bool> {
        // Any address in a locked IPv6 network selects the network lock. Also
        // accept the network in the form printed by blocked.
        let [ip, network] = covering(access::address(network_base(ip))?)?;
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let locks = tx.execute(
            "DELETE FROM records WHERE kind='locks'
               AND json_extract(payload,'$.scope')=?2 AND json_extract(payload,'$.type')='soft'
               AND json_type(payload,'$.automatic')='true' AND json_extract(payload,'$.rule') IN (?1,?3)",
            [ip.as_str(), scope, network.as_str()],
        )?;
        let counters = tx.execute(
            "DELETE FROM failed_attempts WHERE scope=?2 AND ip=?1",
            [ip.as_str(), scope],
        )?;
        tx.commit()?;
        Ok(locks + counters > 0)
    }
}

// The exact address and, for IPv6, the network used by automatic locks.
fn covering(ip: IpAddr) -> Result<[String; 2]> {
    let ip = ip.to_canonical().to_string();
    let network = access::rate_address(&ip)?;
    Ok([ip, network])
}
pub(super) fn network_base(rule: &str) -> &str {
    rule.strip_suffix("/64")
        .filter(|ip| ip.contains(':'))
        .unwrap_or(rule)
}
// Automatic locks contain an exact address or a complete IPv6 /64.
fn canonical(rule: &str) -> Result<String> {
    let base = network_base(rule);
    let [ip, network] = covering(access::address(base)?)?;
    Ok(if base == rule { ip } else { network })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::{
        os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
        path::PathBuf,
    };

    struct Directory(PathBuf);
    impl Directory {
        fn create() -> Result<Self> {
            let path = std::env::temp_dir().canonicalize()?.join(format!(
                "console-locks-{}-{}",
                std::process::id(),
                SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
            ));
            fs::DirBuilder::new().mode(0o700).create(&path)?;
            Ok(Self(path))
        }
        fn open(&self) -> Result<Locks> {
            Locks::open_at(&self.0, unsafe { libc::geteuid() }, unsafe {
                libc::getegid()
            })
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn activity_pages_are_stable_and_unlock_is_scope_bound() -> Result<()> {
        let dir = Directory::create()?;
        let mut locks = dir.open()?;
        for _ in 0..103 {
            assert!(locks.attempt("192.0.2.12".parse()?, true)?);
        }
        let first = locks.activity(false, i64::MAX)?;
        assert_eq!(first.len(), 101);
        assert!(first[0].success);
        for _ in 0..5 {
            assert!(!locks.attempt("2001:db8::4".parse()?, false)?);
        }
        let tail = locks.activity(false, first[99].id)?;
        assert_eq!(tail.len(), 3);
        assert_eq!(tail[0].id, first[100].id);
        assert!(!locks.activity(false, i64::MAX)?[0].success);
        for (scope, kind, automatic) in [
            ("admin", "hard", true),
            ("hosts:1", "soft", true),
            ("admin", "soft", false),
        ] {
            let item = serde_json::json!({"scope":scope, "rule":"192.0.2.5","type":kind,"automatic":automatic});
            locks.0.execute(
                "INSERT INTO records(kind,payload,updated) VALUES('locks',?1,1)",
                [item.to_string()],
            )?;
            assert!(!locks.unlock_id(locks.0.last_insert_rowid())?);
        }
        let rows = locks.activity(true, i64::MAX)?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].ip, "2001:db8::4");
        assert!(!locks.unlock_id(first[0].id)?);
        assert!(locks.unlock_id(rows[0].id)?);
        assert!(!locks.unlock_id(rows[0].id)?);
        assert!(locks.activity(true, i64::MAX)?.is_empty());
        Ok(())
    }

    #[test]
    fn snapshot_exemptions_are_temporary_but_locks_and_replay_floors_survive() -> Result<()> {
        let dir = Directory::create()?;
        let ip = "192.0.2.27".parse()?;
        let mut locks = dir.open()?;
        locks.restore_codes(&[("digest".into(), 300)])?;
        for _ in 0..5 {
            assert!(!locks.admin_attempt(ip, false, false)?);
        }
        assert!(locks.blocked_peer(ip)?);
        assert!(!locks.admin_attempt(ip, false, true)?);
        assert!(locks.admin_attempt(ip, true, true)?);
        drop(locks);
        let mut locks = dir.open()?;
        assert!(locks.blocked_peer(ip)?);
        assert!(!locks.admin_attempt(ip, true, false)?);
        locks.restore_codes(&[("digest".into(), 270)])?;
        assert_eq!(
            locks
                .0
                .query_row("SELECT at FROM used_codes WHERE key='digest'", [], |r| r
                    .get::<_, i64>(0))?,
            300
        );
        Ok(())
    }

    #[test]
    fn exact_addresses_persist_and_only_automatic_locks_are_cleared() -> Result<()> {
        let dir = Directory::create()?;
        let mut locks = dir.open()?;
        let first = "2001:db8::1".parse()?;
        let second = "2001:db8::2".parse()?;
        for _ in 0..4 {
            assert!(!locks.attempt(first, false)?);
        }
        drop(locks);
        let mut locks = dir.open()?;
        assert!(locks.blocked()?.is_empty());
        assert!(!locks.attempt(first, false)?);
        assert!(locks.attempt(second, true)?);
        for _ in 0..5 {
            assert!(!locks.attempt("::ffff:192.0.2.1".parse()?, false)?);
        }
        drop(locks);
        let mut locks = dir.open()?;
        assert_eq!(locks.blocked()?, ["192.0.2.1", "2001:db8::1"]);
        assert!(!locks.attempt(first, true)?);
        assert!(locks.unblock("2001:db8:0::1")?);
        assert!(locks.attempt(first, true)?);
        assert!(!locks.unblock("2001:db8::1")?);
        assert!(!locks.attempt(second, false)?);
        assert!(locks.unblock("2001:db8::2")?);
        for bad in [
            "",
            "192.0.2.1/32",
            "2001:db8::2-2001:db8::5",
            "*",
            "localhost",
            "' OR 1=1",
        ] {
            assert!(locks.unblock(bad).is_err());
        }
        for (scope, kind, automatic) in [
            ("admin", "soft", false),
            ("admin", "hard", true),
            ("hosts:1", "soft", true),
        ] {
            let payload = serde_json::json!({"scope":scope, "rule":"192.0.2.1","type":kind,"automatic":automatic});
            locks.0.execute(
                "INSERT INTO records(kind,payload,updated) VALUES('locks',?1,1)",
                [payload.to_string()],
            )?;
        }
        assert!(locks.unblock("::ffff:192.0.2.1")?);
        assert!(locks.blocked()?.is_empty());
        assert_eq!(
            locks
                .0
                .query_row("SELECT count(*) FROM records WHERE kind='locks'", [], |r| r
                    .get::<_, usize>(0))?,
            3
        );
        Ok(())
    }

    #[test]
    fn network_locks_can_be_listed_and_released() -> Result<()> {
        let dir = Directory::create()?;
        let mut locks = dir.open()?;
        let peer = "2001:db8::abcd".parse()?;
        let lock = |locks: &mut Locks| -> Result<()> {
            for i in 1..=16 {
                for _ in 0..5 {
                    assert!(!locks.attempt(format!("2001:db8::{i:x}").parse()?, false)?);
                }
            }
            Ok(())
        };
        assert!(!locks.blocked_peer(peer)?);
        for selector in ["2001:db8::/64", "2001:db8::7"] {
            lock(&mut locks)?;
            assert_eq!(locks.blocked()?, ["2001:db8::/64"]);
            assert!(locks.blocked_peer(peer)? && !locks.attempt(peer, true)?);
            assert!(!locks.blocked_peer("2001:db8:0:1::1".parse()?)?);
            assert!(!locks.unblock("2001:db8:0:1::1")?);
            assert!(locks.unblock(selector)?);
            assert!(!locks.blocked_peer(peer)? && locks.attempt(peer, true)?);
        }
        lock(&mut locks)?;
        let rows = locks.activity(true, i64::MAX)?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].ip, "2001:db8::/64");
        assert!(locks.unlock_id(rows[0].id)?);
        assert!(locks.blocked()?.is_empty());
        Ok(())
    }

    #[test]
    fn login_history_is_bounded_and_locks_survive_trimming() -> Result<()> {
        let dir = Directory::create()?;
        let mut locks = dir.open()?;
        for _ in 0..5 {
            assert!(!locks.attempt("127.0.0.1".parse()?, false)?);
        }
        locks.0.execute_batch(
            "WITH RECURSIVE seq(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM seq WHERE i<5000)
        INSERT INTO records(kind,payload,updated) SELECT 'login_logs','{}',i FROM seq;",
        )?;
        let count = locks.0.query_row(
            "SELECT count(*) FROM records WHERE kind='login_logs'",
            [],
            |r| r.get::<_, usize>(0),
        )?;
        assert!((1985..=2048).contains(&count));
        assert_eq!(locks.blocked()?, ["127.0.0.1"]);
        Ok(())
    }

    #[test]
    fn rejects_insecure_directory_and_linked_files() -> Result<()> {
        let dir = Directory::create()?;
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o750))?;
        assert!(dir.open().is_err());
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o700))?;
        let path = dir.0.join(FILE);
        symlink("target", &path)?;
        assert!(dir.open().is_err());
        fs::remove_file(&path)?;
        drop(dir.open()?);
        fs::hard_link(&path, dir.0.join("second"))?;
        assert!(dir.open().is_err());
        fs::remove_file(dir.0.join("second"))?;
        symlink("target", dir.0.join(format!("{FILE}-journal")))?;
        assert!(dir.open().is_err());
        assert!(!dir.0.join("target").exists());
        Ok(())
    }
}
