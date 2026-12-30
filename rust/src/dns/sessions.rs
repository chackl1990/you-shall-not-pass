//! Single-origin control panel sessions. Cookies are discarded after each
//! change. A login redirect is inspected locally and never followed.
use super::{native::*, *};
use scraper::{ElementRef, Html, Selector};

struct Session<'a, 'b> {
    context: &'a mut Context<'b>,
    cookies: Fields,
}
impl Session<'_, '_> {
    fn request(
        &mut self,
        verb: &str,
        path: &str,
        data: Value,
        as_json: bool,
        redirect: bool,
    ) -> Result<Reply> {
        let mut h = json!({});
        if !self.cookies.is_empty() {
            h["Cookie"] = json!(
                self.cookies
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join("; ")
            );
        }
        let host = self.context.host;
        if self.context.slug == "firstdomains" && path == "/client/login.php" {
            h["Referer"] = json!(format!("https://{host}/client/account_manager.php"));
        }
        let (body, media) = if data.is_null() {
            (Vec::new(), "")
        } else if as_json {
            (serde_json::to_vec(&data)?, "application/json")
        } else {
            (
                pairs(&data)?.into_bytes(),
                "application/x-www-form-urlencoded",
            )
        };
        let r = self
            .context
            .wire(host, verb, path, h, body, media, redirect)?;
        for cookie in r.headers.get_all("set-cookie") {
            let raw = cookie.to_str()?.split(';').next().ok_or("cookie")?;
            if let Some((key, value)) = raw.split_once('=') {
                check(!key.is_empty() && key.len() <= 256 && value.len() <= 4096)?;
                self.cookies.insert(key.into(), value.into());
                check(self.cookies.len() <= 64)?;
            }
        }
        Ok(r)
    }
    fn post(&mut self, path: &str, data: Value) -> Result<Reply> {
        self.request("POST", path, data, false, true)
    }
    fn get(&mut self, path: &str) -> Result<Reply> {
        self.request("GET", path, Value::Null, false, false)
    }
    fn html(&mut self, path: &str) -> Result<Html> {
        html(&self.get(path)?)
    }
}
fn html(r: &Reply) -> Result<Html> {
    Ok(Html::parse_document(std::str::from_utf8(&r.body)?))
}
fn selector(s: &str) -> Selector {
    Selector::parse(s).expect("fixed selector")
}
fn value(el: ElementRef<'_>) -> Result<String> {
    el.attr("value")
        .map(String::from)
        .ok_or_else(|| "missing form field".into())
}
fn text(el: ElementRef<'_>) -> String {
    el.text().collect::<String>().trim().to_owned()
}

pub(super) fn change(ctx: &mut Context<'_>, receipt: Option<&str>) -> Result<String> {
    let (zone, rel, name, txt, quoted) = (ctx.zone, ctx.rel, ctx.name, ctx.value, ctx.quoted);
    let username = ctx.c("username");
    let password = ctx.c("password");
    let slug = ctx.slug;
    let mut s = Session {
        context: ctx,
        cookies: Fields::new(),
    };
    match slug {
        "inwx" => {
            let mut rpc = |method: &str, fields: Value| -> Result<Value> {
                let r = s
                    .request(
                        "POST",
                        "/jsonrpc/",
                        json!({"method":method,"params":fields}),
                        true,
                        false,
                    )?
                    .json()?;
                check(
                    r["code"] == 1000
                        && (r["resData"]["tfa"].is_null() || r["resData"]["tfa"] == false),
                )?;
                Ok(r)
            };
            rpc(
                "account.login",
                json!({"user":username,"pass":password,"lang":"en"}),
            )?;
            if let Some(record) = receipt {
                rpc("nameserver.deleteRecord", json!({"id":record}))?;
            } else {
                return id(&rpc(
                    "nameserver.createRecord",
                    json!({"domain":zone,"name":name,"type":"TXT","content":txt,"ttl":300}),
                )?["resData"]["id"]);
            }
        }
        "hover" => {
            s.get("/signin")?;
            check(
                s.request(
                    "POST",
                    "/signin/auth.json",
                    json!({"username":username,"password":password}),
                    false,
                    false,
                )?
                .json()?["succeeded"]
                    == true,
            )?;
            let path = format!("/api/domains/{zone}/dns");
            let r = if receipt.is_some() {
                let reply = s.get(&path)?.json()?;
                let item = unique(
                    rows(&reply["domains"])?
                        .iter()
                        .filter(|r| r["domain_name"] == zone),
                )?;
                let entry =
                    unique(rows(&item["entries"])?.iter().filter(|r| {
                        r["name"] == rel && r["type"] == "TXT" && r["content"] == txt
                    }))?;
                s.request(
                    "DELETE",
                    &format!("/api/dns/{}", id(&entry["id"])?),
                    Value::Null,
                    false,
                    false,
                )?
            } else {
                s.request(
                    "POST",
                    &path,
                    json!({"name":rel,"type":"TXT","ttl":900,"content":txt}),
                    false,
                    false,
                )?
            };
            check(r.json()?["succeeded"] == true)?;
        }
        "firstdomains" => {
            s.post(
                "/client/login.php",
                json!({"action":"login","account_login":username,"account_password":password}),
            )?;
            let mut command = |action: &str, mut fields: Value| -> Result<Value> {
                fields["library"] = json!("zone_manager");
                fields["domain_name"] = json!(zone);
                fields["action"] = json!(action);
                let r = s
                    .request("POST", "/client/json_wrapper.php", fields, false, false)?
                    .json()?;
                check(
                    r.is_object()
                        && ["error", "errors"]
                            .iter()
                            .all(|k| r[*k].is_null() || r[*k] == false),
                )?;
                Ok(r)
            };
            if receipt.is_some() {
                let r = command("load_records", json!({}))?;
                let item =
                    unique(rows(&r["rows"])?.iter().map(|r| &r["cell"]).filter(|a| {
                        a[3] == txt && a[2] == "TXT" && (a[1] == name || a[1] == rel)
                    }))?;
                command("del_records", json!({"checked_records":id(&item[0])?}))?;
            } else {
                command(
                    "add_record",
                    json!({"host_name":name,"record_type":"TXT","record_content":txt}),
                )?;
            }
        }
        "he" => {
            let zid = s.context.key("zone_id")?;
            s.get("/")?;
            s.post("/", json!({"email":username,"pass":password}))?;
            let mut params =
                json!({"menu":"edit_zone","hosted_dns_editzone":1,"hosted_dns_zoneid":zid});
            let path = format!("/?{}", pairs(&params)?);
            let records = |s: &mut Session<'_, '_>| -> Result<Vec<String>> {
                let doc = s.html(&path)?;
                let table = doc
                    .select(&selector("#dns_main_content table"))
                    .next()
                    .ok_or("missing records")?;
                let mut ids = Vec::new();
                for row in table.select(&selector("tr.dns_tr")) {
                    let cells = row.select(&selector("td")).collect::<Vec<_>>();
                    if cells.len() > 6
                        && text(cells[2]).trim_end_matches('.') == name
                        && text(cells[3]) == "TXT"
                        && cells[6].attr("data") == Some(quoted)
                    {
                        let key = row.attr("id").ok_or("record id")?;
                        check(code(key))?;
                        ids.push(key.into());
                    }
                }
                Ok(ids)
            };
            let current = records(&mut s)?;
            let fields = if let Some(row) = receipt {
                check(unique(current)? == row)?;
                json!({"hosted_dns_delrecord":1,"hosted_dns_delconfirm":"delete","hosted_dns_recordid":row})
            } else {
                check(current.is_empty())?;
                json!({"hosted_dns_editrecord":"Submit","Name":name,"Type":"TXT","Content":txt,"Priority":"","TTL":300})
            };
            params
                .as_object_mut()
                .unwrap()
                .extend(fields.as_object().unwrap().clone());
            s.post("/", params)?;
            let current = records(&mut s)?;
            if receipt.is_none() {
                return unique(current);
            }
            check(current.is_empty())?;
        }
        "freedns" => {
            let domain = s.context.key("domain_id")?;
            s.post(
                "/zc.php?step=2",
                json!({"action":"auth","submit":"Login","username":username,"password":password}),
            )?;
            let find = |s: &mut Session<'_, '_>| -> Result<Option<String>> {
                let doc = html(&s.request(
                    "POST",
                    &format!("/subdomain/?limit={domain}"),
                    Value::Null,
                    false,
                    false,
                )?)?;
                check(doc.select(&selector("table")).next().is_some())?;
                let mut found = None;
                for row in doc.select(&selector("tr")) {
                    let cells = row
                        .child_elements()
                        .filter(|e| e.value().name() == "td")
                        .collect::<Vec<_>>();
                    if cells.len() < 3
                        || !cells[1]
                            .select(&selector("a"))
                            .next()
                            .is_some_and(|e| text(e) == name)
                        || text(cells[2]) != "TXT"
                    {
                        continue;
                    }
                    let id = value(
                        row.select(&selector("td input"))
                            .next()
                            .ok_or("record id")?,
                    )?;
                    check(code(&id) && found.is_none())?;
                    let page = s.html(&format!("/subdomain/edit.php?data_id={id}"))?;
                    let address = value(unique(page.select(&selector("input[name=address]")))?)?;
                    check(address == txt || address == quoted)?;
                    found = Some(id);
                }
                Ok(found)
            };
            if let Some(record) = receipt {
                check(find(&mut s)?.as_deref() == Some(record))?;
                s.post(
                    "/subdomain/delete2.php",
                    json!({"data_id[]":record,"submit":"delete selected"}),
                )?;
                check(find(&mut s)?.is_none())?;
            } else {
                check(find(&mut s)?.is_none())?;
                s.post("/subdomain/save.php?step=2",json!({"type":"TXT","subdomain":rel,"domain_id":domain,"address":quoted,"send":"Save!"}))?;
                return find(&mut s)?.ok_or_else(|| "cannot identify new record".into());
            }
        }
        "strato" => {
            let path = "/apps/CustomerService";
            s.get(path)?;
            let login = s.post(
                path,
                json!({"identifier":username,"passwd":password,"action_customer_login.x":"Login"}),
            )?;
            let query = login
                .header("location")?
                .split_once('?')
                .ok_or("missing login session")?
                .1;
            let sid =
                unique(form_urlencoded::parse(query.as_bytes()).filter(|(k, _)| k == "sessionID"))?
                    .1;
            let mut params = json!({"sessionID":sid,"cID":s.context.key("package_id")?,"node":"ManageDomains","vhost":zone});
            let url = format!("{path}?{}&action_show_txt_records=", pairs(&params)?);
            let records = |s: &mut Session<'_, '_>| -> Result<(Vec<[String; 3]>, String)> {
                let doc = s.html(&url)?;
                let button =
                    unique(doc.select(&selector("input[name=action_change_txt_records]")))?;
                let form = button
                    .ancestors()
                    .filter_map(ElementRef::wrap)
                    .find(|e| e.value().name() == "form")
                    .ok_or("no form")?;
                let mut entries = Vec::new();
                let mut names = form
                    .select(&selector("input[name=prefix]"))
                    .map(value)
                    .collect::<Result<Vec<_>>>()?
                    .into_iter();
                let mut data = form
                    .select(&selector("textarea[name=value]"))
                    .map(|e| e.text().collect::<String>())
                    .collect::<Vec<_>>()
                    .into_iter();
                for select in form.select(&selector("select[name=type]")) {
                    let kind = value(unique(select.select(&selector("option[selected]")))?)?;
                    let (p, v) = (
                        names.next().ok_or("missing prefix")?,
                        data.next().ok_or("missing value")?,
                    );
                    if !p.is_empty() || !v.is_empty() {
                        entries.push([p, kind, v]);
                    }
                }
                check(names.next().is_none() && data.next().is_none())?;
                Ok((entries, value(button)?))
            };
            let (before, button) = records(&mut s)?;
            let entry = [rel.to_owned(), "TXT".into(), txt.into()];
            let deleting = receipt.is_some();
            if deleting {
                check(unique(before)? == entry)?;
            } else {
                check(before.is_empty())?;
            }
            params["prefix"] = json!(if deleting { "" } else { rel });
            params["type"] = json!("TXT");
            params["value"] = json!(if deleting { "" } else { txt });
            params["action_change_txt_records"] = json!(button);
            s.post(path, params)?;
            let after = records(&mut s)?.0;
            if deleting {
                check(after.is_empty())?;
            } else {
                check(unique(after)? == entry)?;
            }
        }
        _ => return Err("unknown panel".into()),
    }
    Ok(String::new())
}
