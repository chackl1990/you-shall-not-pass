//! Writable installations share the Ruby lock, key, AES-GCM envelope and
//! SQLite schema. Only the supervisor holds the lease for the service lifetime.
//! A short-lived management helper gets the same open file description.
use super::*;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rusqlite::{TransactionBehavior, params};
use std::{fs::File, io::Write, os::fd::AsRawFd, time::Duration};

pub struct Lease(File);

pub fn writable(dir: &Path) -> Result<bool> {
    use std::ffi::CString;
    let path = CString::new(dir.as_os_str().as_bytes())?;
    let mut flags: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(path.as_ptr(), &mut flags) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let meta = dir.symlink_metadata()?;
    if !meta.is_dir() {
        return Err("invalid installation directory".into());
    }
    // Bind mounts can be owned by a different host UID or ACL. Do not
    // change their metadata. The lock and SQLite opens enforce real access.
    Ok(flags.f_flag & libc::ST_RDONLY == 0)
}

fn regular(meta: &fs::Metadata) -> bool {
    meta.is_file() && meta.nlink() == 1
}

fn private() -> fs::OpenOptions {
    let mut options = File::options();
    options
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    options
}

impl Lease {
    /// An offline operator can inherit PID 1's lock, without receiving
    /// permission to create files or enumerate the installation directory.
    pub fn operator(dir: &Path) -> Result<Self> {
        use std::os::fd::FromRawFd;
        if let Ok(raw) = std::env::var("YSNP_OPERATOR_FD") {
            let fd = raw.parse::<i32>()?;
            if fd < 3 || unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
                return Err("invalid installation descriptor".into());
            }
            return Self::from_file(dir, unsafe { File::from_raw_fd(fd) });
        }
        Self::acquire(dir)
    }
    pub fn acquire(dir: &Path) -> Result<Self> {
        if !writable(dir)? {
            return Err("read-only installation".into());
        }
        let lock = private()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join(".offline.lock"))?;
        Self::from_file(dir, lock)
    }

    pub fn from_file(dir: &Path, file: File) -> Result<Self> {
        let actual = file.metadata()?;
        let expected = dir.join(".offline.lock").symlink_metadata()?;
        if !regular(&actual)
            || !regular(&expected)
            || (actual.dev(), actual.ino()) != (expected.dev(), expected.ino())
        {
            return Err("invalid data lock".into());
        }
        file.try_lock()
            .map_err(|_| "Stop YouShallNotPass and other offline commands first.")?;
        Ok(Self(file))
    }

    pub fn fd(&self) -> i32 {
        self.0.as_raw_fd()
    }

    pub fn check(&self, dir: &Path) -> Result<()> {
        let meta = dir.join(".offline.lock").symlink_metadata()?;
        let our = self.0.metadata()?;
        if !regular(&meta) || (meta.dev(), meta.ino()) != (our.dev(), our.ino()) {
            return Err("data directory changed".into());
        }
        for name in [
            "gate.sqlite",
            "master.key",
            "gate.sqlite-journal",
            "gate.sqlite-wal",
            "gate.sqlite-shm",
        ] {
            match dir.join(name).symlink_metadata() {
                Ok(m) if regular(&m) => (),
                Err(e)
                    if e.kind() == io::ErrorKind::NotFound && name.starts_with("gate.sqlite-") =>
                {
                    ()
                }
                _ => return Err("invalid installation file".into()),
            }
        }
        Ok(())
    }

    pub fn initialize(&self, dir: &Path) -> Result<()> {
        if dir.join("gate.sqlite").try_exists()? {
            self.check(dir)?;
            inspect(dir)?;
            return self.schema(dir);
        }
        // Never generate a replacement key for a partial restore.
        for item in dir.read_dir()? {
            if item?.file_name() != ".offline.lock" {
                return Err(
                    "incomplete installation, restore the database and matching key".into(),
                );
            }
        }
        let mut bytes = [0; 32];
        OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| "random source unavailable")?;
        let secrets = Secrets::new(&bytes)?;
        let mut key = private()
            .write(true)
            .create_new(true)
            .open(dir.join("master.key"))?;
        key.write_all(&bytes)?;
        key.sync_all()?;
        bytes.fill(0);
        let path = dir.join("gate.sqlite");
        private().write(true).create_new(true).open(&path)?;
        let mut db = connect(&path)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "CREATE TABLE records(id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, payload TEXT NOT NULL, updated INTEGER NOT NULL);
             CREATE INDEX records_kind_id_index ON records(kind,id);
             CREATE INDEX records_kind_updated_index ON records(kind,updated);
             CREATE TABLE metrics_auth(id INTEGER PRIMARY KEY, encrypted_key TEXT NOT NULL, required INTEGER NOT NULL);"
        )?;
        let mut settings = json!({"name":"Settings","timezone":"Europe/Vienna",
            "global_ids":[],"trusted_proxies":[],"blocked_response":"444",
            "monitoring_enabled":true,"check":secrets.encrypt(b"gate")?});
        save(&tx, "settings", &mut settings)?;
        OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| "random source unavailable")?;
        tx.execute(
            "INSERT INTO metrics_auth VALUES(1,?,1)",
            [secrets.encrypt(URL_SAFE_NO_PAD.encode(bytes).as_bytes())?],
        )?;
        bytes.fill(0);
        tx.commit()?;
        drop(db);
        File::open(dir)?.sync_all()?;
        inspect(dir)?;
        self.schema(dir)
    }

    fn schema(&self, dir: &Path) -> Result<()> {
        // Fresh databases and restored archives can still be in rollback
        // journal mode. Backups pin a reader while a concurrent writer
        // commits, which requires WAL just like the original installation.
        let db = connect(&dir.join("gate.sqlite"))?;
        let journal: String = db.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))?;
        if !journal.eq_ignore_ascii_case("wal") {
            return Err("this installation requires SQLite WAL support".into());
        }
        self.write(dir,|db,_|{
            db.execute_batch(include_str!("schema.sql"))?;
            // Columns added by the Ruby release on first use of these features.
            for (table,column,decl) in [
                ("identities","confirmed_until","INTEGER"),("api_tokens","absolute_expires","INTEGER"),
                ("api_tokens","confirmed_until","INTEGER"),("leases","generation","TEXT"),
                ("leases","tcp_until","REAL"),("leases","udp_until","REAL"),("http_hours","received","INTEGER NOT NULL DEFAULT 0")
            ]{
                if !db.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info(?) WHERE name=?)",(table,column),|r|r.get::<_,bool>(0))?{
                    db.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"))?;
                }
            }
            db.execute_batch("DELETE FROM leases; DELETE FROM form_keys; DELETE FROM identities WHERE boot IS NOT NULL OR expires<=unixepoch(); DELETE FROM api_tokens WHERE expires<=unixepoch();")?;
            Ok(())
        })
    }

    /// Keep a passive WAL connection for the running service. SQLite otherwise
    /// removes both sidecars when the last short-lived writer exits. A reader
    /// sandboxed to the existing inodes cannot and must not recreate them.
    /// No transaction remains open, so checkpoints and backups can proceed.
    pub fn journal(&self, dir: &Path) -> Result<Connection> {
        self.check(dir)?;
        let db = connect(&dir.join("gate.sqlite"))?;
        db.execute_batch("PRAGMA query_only=ON; BEGIN; SELECT id FROM records LIMIT 1; COMMIT;")?;
        Ok(db)
    }

    pub fn read<T>(
        &self,
        dir: &Path,
        operation: impl FnOnce(&Connection, &Secrets) -> Result<T>,
    ) -> Result<T> {
        self.access(dir, false, |db, key| Ok((operation(db, key)?, false)))
    }

    pub fn write<T>(
        &self,
        dir: &Path,
        operation: impl FnOnce(&Connection, &Secrets) -> Result<T>,
    ) -> Result<T> {
        self.access(dir, true, |db, key| Ok((operation(db, key)?, false)))
    }

    /// Commit only after the running supervisor validates the new routes.
    pub fn publish<T, U: Into<crate::activation::Update>>(
        &self,
        dir: &Path,
        operation: impl FnOnce(&Connection, &Secrets) -> Result<(T, U)>,
    ) -> Result<T> {
        self.access(dir, true, operation)
    }

    fn access<T, U: Into<crate::activation::Update>>(
        &self,
        dir: &Path,
        write: bool,
        operation: impl FnOnce(&Connection, &Secrets) -> Result<(T, U)>,
    ) -> Result<T> {
        self.check(dir)?;
        let mut key = private().read(true).open(dir.join("master.key"))?;
        if key.metadata()?.len() != 32 {
            return Err("invalid installation key".into());
        }
        let mut bytes = [0; 32];
        key.read_exact(&mut bytes)?;
        let secrets = Secrets::new(&bytes)?;
        bytes.fill(0);
        let mut db = connect(&dir.join("gate.sqlite"))?;
        if !write {
            db.execute_batch("PRAGMA query_only=ON")?;
        }
        let tx = db.transaction_with_behavior(if write {
            TransactionBehavior::Immediate
        } else {
            TransactionBehavior::Deferred
        })?;
        // Validate the key on the same connection and snapshot as the write.
        super::verify_key(&tx, &secrets)?;
        // Notify the log worker after commit. When local storage is off,
        // committed events are handed over from a private in-memory table.
        let track = write && dir == Path::new("/data");
        let before = if track {
            tx.query_row("SELECT COALESCE(max(id),0) FROM records", [], |row| {
                row.get::<_, i64>(0)
            })?
        } else {
            0
        };
        let (result, changed) = operation(&tx, &secrets)?;
        let notify=track && tx.last_insert_rowid()!=0 && tx.query_row("SELECT EXISTS(SELECT 1 FROM records WHERE kind IN ('audit','certificate_events','login_logs') AND id>?)",[before],|row|row.get::<_,bool>(0))?;
        let changed = changed.into();
        let prepared = crate::activation::Prepared::begin(dir, &tx, &secrets, changed)?;
        let commit = tx.commit();
        prepared.finish(commit.is_ok());
        if changed != crate::activation::Update::None && commit.is_ok() && dir == Path::new("/data")
        {
            crate::feeds::wake();
            crate::logbook::wake();
        }
        commit?;
        if track && db.last_insert_rowid() != 0 {
            crate::logbook::victoria::committed(&db);
        }
        if notify {
            crate::logbook::notice(crate::logbook::Notice::Audit);
        }
        Ok(result)
    }
}

fn connect(path: &Path) -> Result<Connection> {
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.busy_timeout(Duration::from_secs(3))?;
    db.execute_batch(
        "PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY;
        PRAGMA synchronous=FULL; PRAGMA cache_size=-512;",
    )?;
    Ok(db)
}

pub fn save(db: &Connection, kind: &str, value: &mut Value) -> Result<i64> {
    if crate::logbook::victoria::volatile(db, kind, value)? {
        return Ok(0);
    }
    if !value.is_object() {
        return Err("invalid record".into());
    }
    let id = if let Some(raw) = value.get("id") {
        raw.as_i64().filter(|n| *n > 0).ok_or("invalid record ID")?
    } else {
        db.execute(
            "INSERT INTO records(kind,payload,updated) VALUES(?,'{}',unixepoch())",
            [kind],
        )?;
        let id = db.last_insert_rowid();
        value["id"] = json!(id);
        id
    };
    if db.execute(
        "UPDATE records SET payload=?,updated=unixepoch() WHERE kind=? AND id=?",
        params![value.to_string(), kind, id],
    )? != 1
    {
        return Err("missing record".into());
    }
    Ok(id)
}

pub fn get(db: &Connection, kind: &str, id: i64) -> Result<Value> {
    let mut query = db.prepare_cached("SELECT id,payload FROM records WHERE kind=? AND id=?")?;
    let mut rows = query.query((kind, id))?;
    Ok(service_record(kind, rows.next()?.ok_or("missing record")?)?.1)
}

pub fn enabled_user(db: &Connection, username: &str) -> Result<Value> {
    let mut query=db.prepare_cached("SELECT id,payload FROM records WHERE kind='users' AND json_extract(payload,'$.username')=? LIMIT 2")?;
    let mut rows = query.query([username])?;
    let (_, user) = record(rows.next()?.ok_or("missing account")?)?;
    if rows.next()?.is_some()
        || user["enabled"] != true
        || user.get("list_id").is_some()
        || user["npm_reset_required"] == true
    {
        return Err("inactive or ambiguous account".into());
    }
    if !manager(db, &user)? {
        return Err("no assigned services".into());
    }
    Ok(user)
}
pub fn manager(db: &Connection, user: &Value) -> Result<bool> {
    if user.get("list_id").is_some() || user["enabled"] != true {
        return Ok(false);
    }
    if user["admin"] == true {
        return Ok(true);
    }
    let id = user["id"].as_i64().ok_or("missing management ID")?;
    Ok(db.query_row("SELECT EXISTS(SELECT 1 FROM records r, json_each(r.payload,'$.manager_ids') m
        WHERE r.kind IN ('hosts','streams') AND (r.kind!='hosts' OR coalesce(json_extract(r.payload,'$.type'),'')!='management')
        AND json_type(r.payload,'$.manager_ids')='array' AND m.type='integer' AND m.value=?)",[id],|r|r.get(0))?)
}
pub fn actor(db: &Connection, username: &str) -> Result<Value> {
    let user = enabled_user(db, username)?;
    if user["force_change"] == true {
        return Err("password change required".into());
    }
    Ok(user)
}

pub fn admin(db: &Connection, name: &str) -> Result<()> {
    if actor(db, name)?["admin"] != true {
        return Err("administrator required".into());
    }
    Ok(())
}

pub fn audit(db: &Connection, actor: &str, action: &str, scope: &str) -> Result<()> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    save(
        db,
        "audit",
        &mut json!({"at":now,"actor":actor,"action":action,"scope":scope}),
    )?;
    Ok(())
}

pub fn all(db: &Connection, kind: &str) -> Result<Vec<Value>> {
    let mut q = db.prepare_cached("SELECT id,payload FROM records WHERE kind=? ORDER BY id")?;
    let mut rows = q.query([kind])?;
    let mut result = Vec::new();
    let mut budget = 32 * 1024 * 1024usize;
    while let Some(row) = rows.next()? {
        budget = budget
            .checked_sub(row.get_ref(1)?.as_bytes()?.len())
            .ok_or("record limit")?;
        if result.len() >= 65536 {
            return Err("record limit".into());
        }
        let (id, mut value) = service_record(kind, row)?;
        if kind == "user_lists" && value["type"] != "local" {
            value = json!({"id":id,"name":value["name"],"type":"retired","enabled":false});
        }
        result.push(value);
    }
    Ok(result)
}
pub fn delete(db: &Connection, kind: &str, id: i64) -> Result<()> {
    if id <= 0 || db.execute("DELETE FROM records WHERE kind=? AND id=?", (kind, id))? != 1 {
        return Err("missing record".into());
    }
    Ok(())
}
pub fn random_hex<const N: usize>() -> Result<String> {
    use std::fmt::Write;
    let mut bytes = [0; N];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| "random source unavailable")?;
    let mut result = String::with_capacity(N * 2);
    for b in &bytes {
        write!(result, "{b:02x}")?;
    }
    bytes.fill(0);
    Ok(result)
}
pub fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

pub fn recent(db: &Connection, kind: &str, limit: i64) -> Result<Vec<Value>> {
    let mut q =
        db.prepare_cached("SELECT id,payload FROM records WHERE kind=? ORDER BY id DESC LIMIT ?")?;
    let mut cursor = q.query((kind, limit.clamp(1, 10000)))?;
    let mut rows = Vec::new();
    while let Some(row) = cursor.next()? {
        rows.push(service_record(kind, row)?.1);
    }
    Ok(rows)
}
