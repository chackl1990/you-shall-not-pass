//! Shipped definitions are immutable. Changes to operator definitions use a
//! revision from the edit form to avoid silent concurrent overwrites.
use super::*;
use crate::store::managed;
use rusqlite::Connection;
use std::sync::OnceLock;

const KIND: &str = "dns_providers";
const LIMIT: usize = 256;
fn shipped() -> Result<&'static BTreeMap<String, Provider>> {
    static SET: OnceLock<Option<BTreeMap<String, Provider>>> = OnceLock::new();
    SET.get_or_init(|| {
        let mut map = BTreeMap::new();
        for p in serde_json::from_str::<Vec<Provider>>(include_str!("providers.json")).ok()? {
            if map.insert(p.slug.clone(), p).is_some() {
                return None;
            }
        }
        Some(map)
    })
    .as_ref()
    .ok_or_else(|| "invalid built-in provider catalog".into())
}

pub fn built_in(slug: &str) -> Result<bool> {
    Ok(shipped()?.contains_key(slug))
}

fn custom(db: &Connection, name: &str) -> Result<Option<(i64, Provider)>> {
    let mut q = db.prepare_cached(
        "SELECT id,payload FROM records WHERE kind=? AND json_extract(payload,'$.slug')=? LIMIT 2",
    )?;
    let mut rows = q.query((KIND, name))?;
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let id: i64 = row.get(0)?;
    let value: Value = serde_json::from_str(row.get_ref(1)?.as_str()?)?;
    let p = Provider::parse(&serde_json::to_string(&value["definition"])?)?;
    if rows.next()?.is_some() || p.slug != name || value["id"] != id || built_in(name)? {
        return Err("invalid custom DNS provider".into());
    }
    Ok(Some((id, p)))
}
pub fn find(db: &Connection, name: &str) -> Result<Provider> {
    if let Some(p) = shipped()?.get(name) {
        p.validate()?;
        return Ok(serde_json::from_value(serde_json::to_value(p)?)?);
    }
    custom(db, name)?
        .map(|(_, p)| p)
        .ok_or_else(|| "unknown provider".into())
}

fn listing(p: &Provider, system: bool) -> Value {
    let mut fields = p.fields.clone();
    if !matches!(p.slug.as_str(), "cloudflare" | "dnsmulti") {
        fields.insert(0, "zone".into());
    }
    json!({"slug":p.slug,"name":p.label,"fields":fields,"built_in":system,"native":!p.protocol.is_empty()})
}

pub fn list(db: &Connection) -> Result<Vec<Value>> {
    let mut rows: Vec<_> = shipped()?.values().map(|p| listing(p, true)).collect();
    let mut q = db.prepare("SELECT payload FROM records WHERE kind=? ORDER BY id LIMIT ?")?;
    let mut cursor = q.query((KIND, LIMIT as i64 + 1))?;
    let mut names = BTreeSet::new();
    while let Some(row) = cursor.next()? {
        let saved: Value = serde_json::from_str(row.get_ref(0)?.as_str()?)?;
        let p = Provider::parse(&serde_json::to_string(&saved["definition"])?)?;
        if saved["slug"] != p.slug
            || built_in(&p.slug)?
            || !names.insert(p.slug.clone())
            || names.len() > LIMIT
        {
            return Err("invalid provider catalog".into());
        }
        rows.push(listing(&p, false));
    }
    rows.sort_by_cached_key(|r| r["name"].as_str().unwrap_or("").to_ascii_lowercase());
    Ok(rows)
}

fn unused(db: &Connection, name: &str) -> Result<()> {
    let in_use:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM records WHERE kind='certificates' AND
        (json_extract(payload,'$.dns_provider')=? OR EXISTS(SELECT 1 FROM json_each(payload,'$.dns_dependencies') WHERE value=?)))",
        (name,name),|r|r.get(0))?;
    if in_use {
        return Err("provider in use".into());
    }
    Ok(())
}

pub fn save(
    db: &Connection,
    actor: &str,
    slug: &str,
    revision: &str,
    definition: &str,
) -> Result<Value> {
    managed::admin(db, actor)?;
    let p = Provider::parse(definition)?;
    if built_in(&p.slug)? || p.fields.iter().any(|k| k == "zone") || p.fields.is_empty() {
        return Err("reserved provider or field name".into());
    }
    let mut row = json!({"slug":p.slug,"definition":p});
    match custom(db, &p.slug)? {
        Some((id, current)) if slug == p.slug && revision == current.fingerprint()? => {
            unused(db, slug)?;
            row["id"] = json!(id);
        }
        None if slug.is_empty() && revision.is_empty() => {
            let count: i64 =
                db.query_row("SELECT COUNT(*) FROM records WHERE kind=?", [KIND], |r| {
                    r.get(0)
                })?;
            if count >= LIMIT as i64 {
                return Err("provider limit".into());
            }
        }
        _ => return Err("provider changed or already exists".into()),
    }
    managed::save(db, KIND, &mut row)?;
    managed::audit(db, actor, "Save DNS provider", &p.slug)?;
    Ok(json!({"saved":true}))
}

pub fn delete(db: &Connection, actor: &str, slug: &str, revision: &str) -> Result<Value> {
    managed::admin(db, actor)?;
    let (id, provider) = custom(db, slug)?.ok_or("provider unavailable")?;
    if revision != provider.fingerprint()? {
        return Err("provider changed".into());
    }
    unused(db, slug)?;
    if db.execute("DELETE FROM records WHERE kind=? AND id=?", (KIND, id))? != 1 {
        return Err("provider missing".into());
    }
    managed::audit(db, actor, "Delete DNS provider", slug)?;
    Ok(json!({"deleted":true}))
}
