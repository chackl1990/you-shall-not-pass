use super::*;

fn safe_label(label: &str) -> bool {
    (1..=64).contains(&label.len())
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

impl Plan<'_> {
    // Stream historical rows. Metadata may contain credentials, request bodies,
    // tokens and old directives, so the SQL query never reads it.
    pub(super) fn audit(&mut self, src: &Connection) -> Result<()> {
        if !contains(src, "audit_log")? {
            return Ok(());
        }
        let mut query = src.prepare(
            "SELECT id, unixepoch(created_on), user_id, action, object_type, object_id
             FROM audit_log ORDER BY id",
        )?;
        let mut cursor = query.query([])?;
        let mut skipped = false;
        let mut last = 0;
        while let Some(row) = cursor.next()? {
            let number: i64 = row.get(0)?;
            if number <= last {
                return Err("ambiguous NPM audit id".into());
            }
            last = number;
            let at: Option<i64> = row.get(1)?;
            let uid = row.get::<_, Option<i64>>(2)?.unwrap_or_default();
            let action = row.get::<_, Option<String>>(3)?.unwrap_or_default();
            let kind = row.get::<_, Option<String>>(4)?.unwrap_or_default();
            let object = row.get::<_, Option<i64>>(5)?.unwrap_or_default();
            if at.is_none() || !safe_label(&action) || !safe_label(&kind) {
                skipped = true;
                continue;
            }
            self.save(
                "audit",
                json!({
                    "at":at, "scope":"admin", "actor":format!("NPM user #{uid}"),
                    "action":format!("NPM {action} {kind} #{object}"),"npm_audit_id":number,
                }),
            )?;
        }
        if skipped {
            self.warnings
                .push("Skipped NPM audit events with unknown timestamp or action format".into());
        }
        if self.counts.contains_key("audit") {
            self.warnings
                .push("NPM audit timestamps without a time zone are interpreted as UTC".into());
        }
        Ok(())
    }
}

pub(super) fn default_site(
    src: &Connection,
    warnings: &mut Vec<String>,
) -> Result<Option<&'static str>> {
    if !contains(src, "setting")? {
        return Ok(None);
    }
    let mut query = src.prepare("SELECT CASE value WHEN '404' THEN 1 WHEN '444' THEN 2 WHEN 'congratulations' THEN 3 ELSE 0 END FROM setting WHERE id='default-site'")?;
    let mut result = query.query([])?;
    let Some(row) = result.next()? else {
        return Ok(None);
    };
    let value = match row.get::<_, i64>(0)? {
        1 => Some("404"),
        2 => Some("444"),
        3 => Some("welcome"),
        _ => None,
    };
    if result.next()?.is_some() {
        return Err("ambiguous NPM default site".into());
    }
    warnings.push("Review the original default site. No global setting has been changed.".into());
    Ok(value)
}
