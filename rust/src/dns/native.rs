//! Fixed protocol adapters for APIs which cannot be expressed as a simple
//! REST sequence, e.g. signed requests, zone compare-and-swap and XML-RPC.
use super::{signing::*, *};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as URL;
use time::{OffsetDateTime, macros::format_description};

pub(super) fn check(ok: bool) -> Result<()> {
    if !ok {
        return Err("provider rejected the operation or returned an unexpected response".into());
    }
    Ok(())
}
pub(super) fn id(value: &Value) -> Result<String> {
    let s = if value.is_u64() {
        value.to_string()
    } else {
        string(value)?.into()
    };
    check(code(&s))?;
    Ok(s)
}
pub(super) fn string(v: &Value) -> Result<&str> {
    v.as_str()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| "missing DNS result".into())
}
pub(super) fn rows(v: &Value) -> Result<&[Value]> {
    v.as_array()
        .map(|a| a.as_slice())
        .ok_or_else(|| "DNS records expected".into())
}
pub(super) fn unique<T>(items: impl IntoIterator<Item = T>) -> Result<T> {
    let mut iter = items.into_iter();
    let item = iter.next().ok_or("no DNS match")?;
    check(iter.next().is_none())?;
    Ok(item)
}
pub(super) fn pairs(v: &Value) -> Result<String> {
    let mut out = String::new();
    for (key, value) in v.as_object().ok_or("invalid form")? {
        if !out.is_empty() {
            out.push('&');
        }
        out.push_str(&encode(key));
        out.push('=');
        match value {
            Value::String(s) => out.push_str(&encode(s)),
            _ if value.is_number() || value.is_boolean() => out.push_str(&value.to_string()),
            _ => return Err("invalid form value".into()),
        }
        check(out.len() <= 1024 * 1024)?;
    }
    Ok(out)
}

pub(super) fn run<T>(
    provider: &Provider,
    transport: &mut impl Transport,
    env: &Fields,
    challenge: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let host = env.get("api_origin").unwrap_or(&provider.host);
    let mut ctx = Context {
        host,
        t: transport,
        env,
        slug: &provider.protocol,
        zone: &env["zone"],
        rel: &env["relative"],
        name: &env["name"],
        value: &env["value"],
        quoted: &env["quoted"],
    };
    let receipt = change(&mut ctx, None)
        .map_err(|e| super::StepFailure::from_error("create", None, None, e.as_ref()))?;
    let result = challenge();
    change(&mut ctx, Some(&receipt))
        .map_err(|e| super::StepFailure::from_error("delete", None, None, e.as_ref()))?;
    result
}
pub(super) struct Context<'a> {
    pub host: &'a str,
    pub t: &'a mut dyn Transport,
    pub env: &'a Fields,
    pub slug: &'a str,
    pub zone: &'a str,
    pub rel: &'a str,
    pub name: &'a str,
    pub value: &'a str,
    pub quoted: &'a str,
}
impl<'a> Context<'a> {
    pub fn c(&self, key: &str) -> &'a str {
        self.env
            .get(&format!("credential.{key}"))
            .map(String::as_str)
            .unwrap_or("")
    }
    pub fn key(&self, key: &str) -> Result<&'a str> {
        let s = self.c(key);
        check(code(s))?;
        Ok(s)
    }
    pub fn wire(
        &mut self,
        host: &str,
        method: &str,
        path: &str,
        mut headers: Value,
        body: Vec<u8>,
        media: &str,
        redirect: bool,
    ) -> Result<Reply> {
        check(
            domain(host)
                && path.starts_with('/')
                && !path.starts_with("//")
                && !path.contains(['#', '\\'])
                && path.len() <= 16384
                && body.len() <= 4_194_304,
        )?;
        if !media.is_empty() {
            headers["content-type"] = json!(media);
        }
        let reply = self.t.send(Call {
            method: method.into(),
            url: format!("https://{host}{path}"),
            headers: serde_json::from_value(headers)?,
            body,
        })?;
        if redirect && matches!(reply.status, 302 | 303) {
            return Ok(reply);
        }
        reply.accepted()
    }
    pub fn json(&mut self, method: &str, path: &str, headers: Value, data: Value) -> Result<Value> {
        let body = if data.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(&data)?
        };
        self.wire(
            self.host,
            method,
            path,
            headers,
            body,
            "application/json",
            false,
        )?
        .json()
    }
    pub fn form(&mut self, path: &str, headers: Value, form: Value) -> Result<Reply> {
        self.wire(
            self.host,
            "POST",
            path,
            headers,
            pairs(&form)?.into_bytes(),
            "application/x-www-form-urlencoded",
            false,
        )
    }
}
pub(super) fn cloudflare_zone(env: &mut Fields, t: &mut impl Transport) -> Result<()> {
    if !env["credential.zone_id"].eq_ignore_ascii_case("auto") {
        return check(code(&env["credential.zone_id"]));
    }
    let mut candidate = env["domain"].as_str();
    while candidate.contains('.') {
        let r = t
            .send(Call {
                method: "GET".into(),
                url: format!(
                    "https://api.cloudflare.com/client/v4/zones?name={candidate}&status=active"
                ),
                headers: Fields::from([(
                    "authorization".into(),
                    format!("Bearer {}", env["credential.api_token"]),
                )]),
                body: vec![],
            })?
            .accepted()?
            .json()?;
        let results = rows(&r["result"])?;
        check(r["success"] == true && results.len() <= 1)?;
        if let Some(zone) = results.first() {
            check(zone["status"] == "active" && zone["name"] == candidate)?;
            env.insert("credential.zone_id".into(), id(&zone["id"])?);
            return Ok(());
        }
        candidate = candidate.split_once('.').ok_or("zone")?.1;
    }
    Err("no matching Cloudflare zone".into())
}

fn change(ctx: &mut Context<'_>, receipt: Option<&str>) -> Result<String> {
    let (zone, rel, name, value, quoted, host) =
        (ctx.zone, ctx.rel, ctx.name, ctx.value, ctx.quoted, ctx.host);
    let now = OffsetDateTime::now_utc();
    let deleting = receipt.is_some();
    let env = ctx.env;
    let c = |key: &str| {
        env.get(&format!("credential.{key}"))
            .map(String::as_str)
            .unwrap_or("")
    };
    let user = c("username");
    let password = c("password");
    let token = c("api_token");
    let api_key = c("api_key");
    let body = match ctx.slug {
        "azure" => {
            let auth = pairs(
                &json!({"client_id":c("client_id"),"client_secret":c("client_secret"),"grant_type":"client_credentials","scope":"https://management.azure.com/.default"}),
            )?;
            let auth = ctx
                .wire(
                    "login.microsoftonline.com",
                    "POST",
                    &format!("/{}/oauth2/v2.0/token", ctx.key("tenant_id")?),
                    json!({}),
                    auth.into_bytes(),
                    "application/x-www-form-urlencoded",
                    false,
                )?
                .json()?;
            let mut headers =
                json!({"Authorization":format!("Bearer {}",string(&auth["access_token"])?)});
            let path = format!(
                "/subscriptions/{}/resourceGroups/{}/providers/Microsoft.Network/dnsZones/{zone}/TXT/{rel}?api-version=2018-05-01",
                ctx.key("subscription")?,
                ctx.key("resource_group")?
            );
            if let Some(tag) = receipt {
                headers["If-Match"] = json!(tag);
                ctx.json("DELETE", &path, headers, Value::Null)?;
            } else {
                headers["If-None-Match"] = json!("*");
                let r = ctx.json(
                    "PUT",
                    &path,
                    headers,
                    json!({"properties":{"TTL":60,"TXTRecords":[{"value":[value]}]}}),
                )?;
                let tag = string(&r["etag"])?;
                check(
                    !tag.trim().is_empty()
                        && tag.trim() != "*"
                        && tag.len() <= 256
                        && !tag.chars().any(char::is_control),
                )?;
                return Ok(tag.into());
            }
            String::new()
        }
        "acmedns" => {
            check(name == c("owner"))?;
            if !deleting {
                let r = ctx.json(
                    "POST",
                    "/update",
                    json!({"X-Api-User":user,"X-Api-Key":password}),
                    json!({"subdomain":ctx.key("subdomain")?,"txt":value}),
                )?;
                check(r["txt"] == value)?;
            }
            "retained".into()
        }
        "he-ddns" => {
            if !deleting {
                let r = ctx.form(
                    "/nic/update",
                    json!({}),
                    json!({"hostname":name,"password":password,"txt":value}),
                )?;
                check(matches!(
                    std::str::from_utf8(&r.body)?.split_whitespace().next(),
                    Some("good" | "nochg")
                ))?;
            }
            "retained".into()
        }
        "directadmin" => {
            let mut data = if deleting {
                json!({"action":"select","txtrecs0":format!("name={rel}&value={quoted}")})
            } else {
                json!({"action":"add","type":"TXT","name":rel,"value":quoted})
            };
            data["domain"] = json!(zone);
            let r = ctx.form(
                "/CMD_API_DNS_CONTROL",
                json!({"Authorization":basic(user,password)}),
                data,
            )?;
            let result = unique(form_urlencoded::parse(&r.body).filter(|(k, _)| k == "error"))?;
            check(result.1 == "0")?;
            String::new()
        }
        "cloudns" => {
            let kind = c("auth_type");
            check(matches!(kind, "auth-id" | "sub-auth-id" | "sub-auth-user"))?;
            let mut call = |action: &str, mut data: Value| -> Result<Value> {
                data[kind] = json!(c("auth_id"));
                data["auth-password"] = json!(c("auth_password"));
                data["domain-name"] = json!(zone);
                ctx.form(&format!("/dns/{action}.json"), json!({}), data)?
                    .json()
            };
            if !deleting {
                check(
                    call(
                        "add-record",
                        json!({"record-type":"TXT","host":rel,"record":value,"ttl":60}),
                    )?["status"]
                        == "Success",
                )?;
            } else {
                let mut found = None;
                for page in 1..=20 {
                    let reply = call(
                        "records",
                        json!({"host":rel,"type":"TXT","rows-per-page":100,"page":page,"include-notes":0}),
                    )?;
                    if reply == json!([]) {
                        break;
                    }
                    let records = reply.as_object().ok_or("unexpected record list")?;
                    for (key, row) in records {
                        check(row.is_object())?;
                        if row["type"] == "TXT" && row["host"] == rel && row["record"] == value {
                            check(code(key) && found.replace(key.to_owned()).is_none())?;
                        }
                    }
                    if records.len() < 100 {
                        break;
                    }
                    check(page < 20)?;
                }
                if let Some(id) = found {
                    check(call("delete-record", json!({"record-id":id}))?["status"] == "Success")?;
                }
            }
            String::new()
        }
        "corenetworks" => {
            let r = ctx.json(
                "POST",
                "/auth/token",
                json!({}),
                json!({"login":user,"password":password}),
            )?;
            let h = json!({"Authorization":format!("Bearer {}",string(&r["token"])?)});
            let path = format!("/dnszones/{zone}/records/");
            let data = json!({"name":rel,"type":"TXT","ttl":3600,"data":value});
            let del = format!("{path}delete");
            ctx.json(
                "POST",
                if deleting { &del } else { &path },
                h.clone(),
                data.clone(),
            )?;
            if let Err(e) = ctx.json("POST", &format!("{path}commit"), h.clone(), Value::Null) {
                if !deleting {
                    let _ = ctx.json("POST", &del, h, data);
                }
                return Err(e);
            }
            String::new()
        }
        "regru" => {
            let mut data =
                json!({"domains":[{"dname":zone}],"subdomain":rel,"output_content_type":"plain"});
            let action = if deleting {
                data["record_type"] = json!("TXT");
                data["content"] = json!(value);
                "remove_record"
            } else {
                data["text"] = json!(value);
                "add_txt"
            };
            let r=ctx.form(&format!("/api/regru2/zone/{action}"),json!({}),json!({"username":user,"password":password,"input_format":"json","input_data":data.to_string()}))?.json()?;
            check(r["result"] == "success" && r["answer"]["domains"][0]["result"] == "success")?;
            String::new()
        }
        "googledomains" => {
            let key = if deleting {
                "recordsToRemove"
            } else {
                "recordsToAdd"
            };
            let r=ctx.json("POST",&format!("/v1/acmeChallengeSets/{zone}:rotateChallenges"),json!({}),json!({"accessToken":c("access_token"),"keepExpiredRecords":true,(key):[{"fqdn":name,"digest":value}]}))?;
            check(
                r["error"].is_null()
                    && r["records"]
                        .as_array()
                        .is_some_and(|a| a.iter().any(|row| row["digest"] == value))
                        != deleting,
            )?;
            String::new()
        }
        "netcup" => {
            let mut call = |action: &str, param: &Value| -> Result<Value> {
                let mut r = ctx.json(
                    "POST",
                    "/run/webservice/servers/endpoint.php?JSON",
                    json!({}),
                    json!({"action":action,"param":param}),
                )?;
                check(r["status"] == "success")?;
                Ok(r["responsedata"].take())
            };
            let mut auth = json!({"customernumber":c("customer_number"),"apikey":api_key,"apipassword":c("api_password")});
            let response = call("login", &auth)?;
            auth.as_object_mut().unwrap().remove("apipassword");
            auth["apisessionid"] = json!(string(&response["apisessionid"])?);
            let result = (|| -> Result<()> {
                let mut request = auth.clone();
                request["domainname"] = json!(zone);
                let mut record = json!({"hostname":rel,"type":"TXT","destination":value});
                if deleting {
                    let found = call("infoDnsRecords", &request)?;
                    let row = unique(rows(&found["dnsrecords"])?.iter().filter(|r| {
                        r["hostname"] == rel && r["type"] == "TXT" && r["destination"] == value
                    }))?;
                    record["id"] = json!(id(&row["id"])?);
                    record["deleterecord"] = json!(true);
                }
                request["dnsrecordset"] = json!({"dnsrecords":[record]});
                call("updateDnsRecords", &request)?;
                Ok(())
            })();
            call("logout", &auth)?;
            result?;
            String::new()
        }
        "eurodns" => {
            let path = format!("/dns-zones/{zone}");
            let h = json!({"X-APP-ID":c("app_id"),"X-API-KEY":api_key});
            let before = ctx.json("GET", &path, h.clone(), Value::Null)?;
            let mut after = before.clone();
            let records = after["records"].as_array_mut().ok_or("records expected")?;
            let mut matches = records
                .iter()
                .enumerate()
                .filter(|(_, r)| r["type"] == "TXT" && r["host"] == rel && r["rdata"] == value)
                .map(|(i, _)| i);
            if deleting {
                let pos = unique(matches)?;
                records.remove(pos);
            } else {
                check(matches.next().is_none())?;
                records.push(json!({"type":"TXT","host":rel,"ttl":600,"rdata":value}));
            }
            check(
                ctx.json("POST", &format!("{path}/check"), h.clone(), after.clone())?["report"]["isValid"]
                    == true,
            )?;
            check(ctx.json("GET", &path, h.clone(), Value::Null)? == before)?;
            check(ctx.json("PUT", &path, h, after)?["errors"].is_null())?;
            String::new()
        }
        "hostinger" | "rockenstein" => {
            let rock = ctx.slug == "rockenstein";
            let (path, h, owner) = if rock {
                (
                    format!("/api/dns/zone/{zone}."),
                    json!({"X-AUTH-TOKEN":token}),
                    format!("{name}."),
                )
            } else {
                (
                    format!("/api/dns/v1/zones/{zone}"),
                    json!({"Authorization":format!("Bearer {token}")}),
                    rel.into(),
                )
            };
            let reply = ctx.json("GET", &path, h.clone(), Value::Null)?;
            let mut matches = rows(if rock { &reply["rrsets"] } else { &reply })?
                .iter()
                .filter(|r| r["name"] == owner && r["type"] == "TXT");
            if deleting {
                let rr = unique(matches)?;
                let record = unique(rows(&rr["records"])?)?;
                check(record["content"] == quoted || (!rock && record["content"] == value))?;
            } else {
                check(matches.next().is_none())?;
            }
            if rock {
                let mut data =
                    json!({"name":owner,"type":"TXT","ttl":60,"changetype":"DELETE","records":[]});
                if !deleting {
                    data["changetype"] = json!("REPLACE");
                    data["records"] = json!([{"content":quoted}]);
                }
                ctx.wire(
                    host,
                    "PATCH",
                    &path,
                    h,
                    serde_json::to_vec(&data)?,
                    "application/json",
                    false,
                )?;
            } else if deleting {
                ctx.json(
                    "DELETE",
                    &path,
                    h,
                    json!({"filters":[{"name":rel,"type":"TXT"}]}),
                )?;
            } else {
                ctx.json("PUT",&path,h,json!({"overwrite":false,"zone":[{"name":rel,"type":"TXT","ttl":300,"records":[{"content":value}]}]}))?;
            }
            String::new()
        }
        "hosterby" => {
            let r = ctx.json(
                "POST",
                "/service/account/create/token",
                json!({"Access-Key":c("access_key"),"Secret-Key":c("secret_key")}),
                Value::Null,
            )?;
            let h = json!({"Access-Token":string(&r["payload"]["accessToken"])?});
            let path = format!("/dns/orders/{}/records/txt", ctx.key("order_id")?);
            let result = if deleting {
                let r = ctx.json("GET", &path, h.clone(), Value::Null)?;
                let row = unique(rows(&r["payload"]["records"])?.iter().filter(|row| {
                    row["name"]
                        .as_str()
                        .is_some_and(|s| s.strip_suffix('.').unwrap_or(s) == name)
                }))?;
                check(unique(rows(&row["records"])?)?["content"] == quoted)?;
                ctx.json("DELETE", &format!("{path}/{name}."), h, Value::Null)?
            } else {
                ctx.json("POST",&path,h,json!({"name":format!("{name}."),"ttl":600,"records":[{"content":quoted,"disabled":false}]}))?
            };
            check(
                !result["statusCode"]
                    .as_str()
                    .unwrap_or("")
                    .eq_ignore_ascii_case("error"),
            )?;
            String::new()
        }
        "lws" => {
            let h = json!({"X-Auth-Login":user,"X-Auth-Pass":api_key});
            let path = format!("/v1/domain/{zone}/zdns");
            if deleting {
                let r = ctx.json("GET", &path, h.clone(), Value::Null)?;
                let arr = r
                    .as_array()
                    .or_else(|| {
                        ["records", "data", "zdns", "result"]
                            .iter()
                            .find_map(|k| r[*k].as_array())
                    })
                    .ok_or("missing records")?;
                let row = unique(arr.iter().filter(|row| {
                    let first = |keys: &[&str]| keys.iter().find_map(|k| row[*k].as_str());
                    first(&["name", "host", "hostname"]) == Some(rel)
                        && first(&["type", "record_type"]) == Some("TXT")
                        && first(&["value", "content", "target"]) == Some(value)
                }))?;
                let key = id(row.get("id").unwrap_or(&row["record_id"]))?.parse::<u64>()?;
                ctx.json("DELETE", &path, h, json!({"id":key}))?;
            } else {
                ctx.json(
                    "POST",
                    &path,
                    h,
                    json!({"name":rel,"type":"TXT","value":value,"ttl":300}),
                )?;
            }
            String::new()
        }
        "selectelv2" => {
            let domain = json!({"name":c("account_id")});
            let auth = json!({"auth":{"identity":{"methods":["password"],"password":{"user":{"name":user,"password":password,"domain":domain}}},
                "scope":{"project":{"name":c("project_name"),"domain":domain}}}});
            let reply = ctx.wire(
                "cloud.api.selcloud.ru",
                "POST",
                "/identity/v3/auth/tokens",
                json!({}),
                serde_json::to_vec(&auth)?,
                "application/json",
                false,
            )?;
            let h = json!({"X-Auth-Token":reply.header("x-subject-token")?});
            let path = format!("/domains/v2/zones/{}/rrset", ctx.key("zone_id")?);
            if let Some(record) = receipt {
                let item = format!("{path}/{record}");
                let r = ctx.json("GET", &item, h.clone(), Value::Null)?;
                check(unique(rows(&r["records"])?)?["content"] == quoted)?;
                ctx.json("DELETE", &item, h, Value::Null)?;
                String::new()
            } else {
                id(&ctx.json("POST",&path,h,json!({"name":format!("{name}."),"ttl":300,"type":"TXT","records":[{"content":quoted,"disabled":false}]}))?["id"])?
            }
        }
        "beget" => {
            let mut call = |action: &str, params: Value| -> Result<Value> {
                let mut r=ctx.form(&format!("/api/dns/{action}"),json!({}),json!({"login":user,"passwd":password,"input_format":"json","output_format":"json","input_data":params.to_string()}))?.json()?;
                check(r["status"] == "success" && r["answer"]["status"] == "success")?;
                Ok(r["answer"]["result"].take())
            };
            let data = call("getData", json!({"fqdn":name}))?;
            check(data["set_type"] == 1 || data["set_type"] == "1")?;
            let records = data["records"].as_object().ok_or("records expected")?;
            check(
                records
                    .iter()
                    .all(|(k, r)| k == "TXT" || r.as_array().is_some_and(Vec::is_empty)),
            )?;
            let rows = records.get("TXT").map(rows).transpose()?.unwrap_or(&[]);
            let rr = if deleting {
                check(unique(rows)?["txtdata"] == value)?;
                json!([])
            } else {
                check(rows.is_empty())?;
                json!([{"priority":10,"value":value}])
            };
            let result = call("changeRecords", json!({"fqdn":name,"records":{"TXT":rr}}))?;
            check(!result.is_null() && result != false)?;
            String::new()
        }
        "cpanel" => {
            let h = json!({"Authorization":format!("cpanel {user}:{token}")});
            let mut api = |action: &str, data: Value| -> Result<Value> {
                let mut r = ctx.json(
                    "GET",
                    &format!("/execute/DNS/{action}?{}", pairs(&data)?),
                    h.clone(),
                    Value::Null,
                )?;
                check(r["status"] == 1)?;
                Ok(r["data"].take())
            };
            let data = api("parse_zone", json!({"zone":zone}))?;
            let records = rows(&data)?;
            let zone_b64 = STANDARD.encode(format!("{zone}."));
            let soa = unique(
                records
                    .iter()
                    .filter(|r| r["record_type"] == "SOA" && r["dname_b64"] == zone_b64),
            )?;
            let serial = std::str::from_utf8(&STANDARD.decode(string(&soa["data_b64"][2])?)?)?
                .parse::<u64>()?;
            let mut change = json!({"zone":zone,"serial":serial});
            if deleting {
                let owner = STANDARD.encode(format!("{name}."));
                let values = json!([STANDARD.encode(value)]);
                let row = unique(records.iter().filter(|r| {
                    r["record_type"] == "TXT" && r["dname_b64"] == owner && r["data_b64"] == values
                }))?;
                change["remove"] = json!(id(&row["line_index"])?.parse::<u64>()?);
            } else {
                change["add"]=json!(json!({"dname":format!("{name}."),"ttl":300,"record_type":"TXT","data":[value]}).to_string());
            }
            api("mass_edit_zone", change)?;
            String::new()
        }
        "ispconfig" => {
            let mut call = |method: &str, data: Value| -> Result<Value> {
                let mut r = ctx.json(
                    "POST",
                    &format!("/remote/json.php?{method}"),
                    json!({}),
                    data,
                )?;
                check(r["code"] == "ok")?;
                Ok(r["response"].take())
            };
            let sid = call(
                "login",
                json!({"username":user,"password":password,"client_login":false}),
            )?;
            string(&sid)?;
            let result = if let Some(row) = receipt {
                call(
                    "dns_txt_delete",
                    json!({"session_id":sid,"primary_id":row,"update_serial":true}),
                )
                .and_then(|r| {
                    check(r == "1" || r == 1)?;
                    Ok(String::new())
                })
            } else {
                let time = now.format(format_description!(
                    "[year]-[month]-[day] [hour]:[minute]:[second]"
                ))?;
                let data = json!({"zone":c("zone_id"),"server_id":c("server_id"),"name":format!("{name}."),"type":"txt","data":value,"ttl":"300","aux":"0","active":"y","stamp":time,"update_serial":true});
                call("dns_txt_add",json!({"session_id":sid,"client_id":c("client_id"),"params":data,"update_serial":true})).and_then(|r|id(&r))
            };
            let _ = call("logout", json!({"session_id":sid}));
            result?
        }
        "wedos" => {
            let transition = |month: time::Month| -> Result<OffsetDateTime> {
                let day = time::Date::from_calendar_date(now.year(), month, 31)?;
                Ok(day.with_hms(1, 0, 0)?.assume_utc()
                    - time::Duration::days(day.weekday().number_days_from_sunday() as i64))
            };
            let offset = if (transition(time::Month::March)?..transition(time::Month::October)?)
                .contains(&now)
            {
                2
            } else {
                1
            };
            let hour = (now + time::Duration::hours(offset)).hour();
            let auth = sha1(format!("{}{}{:02}", user, sha1(password), hour));
            let mut wapi = |cmd: &str, mut data: Value| -> Result<Value> {
                data["domain"] = json!(zone);
                let payload =
                    json!({"request":{"user":user,"auth":auth,"command":cmd,"data":data}});
                let mut r = ctx
                    .form(
                        "/wapi/json",
                        json!({}),
                        json!({"request":payload.to_string()}),
                    )?
                    .json()?;
                let response = &mut r["response"];
                check(
                    (response["code"] == "1000" || response["code"] == 1000)
                        && response["command"] == cmd,
                )?;
                Ok(response["data"].take())
            };
            if deleting {
                let r = wapi("dns-rows-list", json!({}))?;
                let record =
                    unique(rows(&r["row"])?.iter().filter(|r| {
                        r["name"] == rel && r["rdtype"] == "TXT" && r["rdata"] == value
                    }))?;
                wapi("dns-row-delete", json!({"row_id":id(&record["ID"])?}))?;
            } else {
                wapi(
                    "dns-row-add",
                    json!({"name":rel,"type":"TXT","rdata":value,"ttl":300}),
                )?;
            }
            wapi("dns-domain-commit", json!({}))?;
            String::new()
        }
        "edgeone" | "tencentcloud" => {
            let service = host.split('.').next().ok_or("service")?;
            let (action, payload, version) = if service == "teo" {
                let z = ctx.key("zone_id")?;
                let (action, data) = if let Some(row) = receipt {
                    ("DeleteDnsRecords", json!({"ZoneId":z,"RecordIds":[row]}))
                } else {
                    (
                        "CreateDnsRecord",
                        json!({"ZoneId":z,"Name":name,"Type":"TXT","Content":value,"TTL":60}),
                    )
                };
                (action, data, "2022-09-01")
            } else {
                let (action, data) = if let Some(row) = receipt {
                    (
                        "DeleteRecord",
                        json!({"Domain":zone,"RecordId":row.parse::<u64>()?}),
                    )
                } else {
                    (
                        "CreateRecord",
                        json!({"Domain":zone,"SubDomain":rel,"RecordType":"TXT","RecordLine":"默认","Value":value,"TTL":600}),
                    )
                };
                (action, data, "2021-03-23")
            };
            let day = now.date().to_string();
            let ts = now.unix_timestamp();
            let scope = format!("{day}/{service}/tc3_request");
            let media = "application/json; charset=utf-8";
            let body = serde_json::to_vec(&payload)?;
            let signed = "content-type;host";
            let canonical = format!(
                "POST\n/\n\ncontent-type:{media}\nhost:{host}\n\n{signed}\n{}",
                sha256(&body)
            );
            let message = format!("TC3-HMAC-SHA256\n{ts}\n{scope}\n{}", sha256(canonical));
            let key = mac(
                mac(mac(format!("TC3{}", c("secret_key")), day), service),
                "tc3_request",
            );
            let auth = format!(
                "TC3-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={}",
                c("secret_id"),
                hex(&mac(key, message))
            );
            let r=ctx.wire(host,"POST","/",json!({"X-TC-Action":action,"X-TC-Version":version,"X-TC-Timestamp":ts.to_string(),"Authorization":auth}),body,media,false)?.json()?;
            check(r["Response"]["Error"].is_null() && !r["Response"]["RequestId"].is_null())?;
            if !deleting {
                id(&r["Response"]["RecordId"])?
            } else {
                String::new()
            }
        }
        "route53" => {
            let path = format!("/2013-04-01/hostedzone/{}/rrset", ctx.key("zone_id")?);
            let action = if deleting { "DELETE" } else { "CREATE" };
            let body = format!(
                r#"<ChangeResourceRecordSetsRequest xmlns="https://route53.amazonaws.com/doc/2013-04-01/">
<ChangeBatch><Changes><Change><Action>{action}</Action>
<ResourceRecordSet><Name>{name}.</Name><Type>TXT</Type><TTL>60</TTL>
<ResourceRecords><ResourceRecord><Value>{quoted}</Value></ResourceRecord></ResourceRecords>
</ResourceRecordSet></Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>"#
            );
            let stamp = stamp(now)?;
            let parts = [&stamp[..8], "us-east-1", "route53", "aws4_request"];
            let scope = parts.join("/");
            let signed = "host;x-amz-date";
            let canonical = format!(
                "POST\n{path}\n\nhost:{host}\nx-amz-date:{stamp}\n\n{signed}\n{}",
                sha256(&body)
            );
            let key = parts.iter().fold(
                format!("AWS4{}", c("secret_access_key")).into_bytes(),
                |key, part| mac(key, part),
            );
            let sig = hex(&mac(
                key,
                format!("AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}", sha256(canonical)),
            ));
            let auth = format!(
                "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={sig}",
                c("access_key_id")
            );
            let r = ctx.wire(
                host,
                "POST",
                &path,
                json!({"Authorization":auth,"X-Amz-Date":stamp}),
                body.into_bytes(),
                "application/xml",
                false,
            )?;
            check(
                xml::parse(&r.body)?.root_element().tag_name().name()
                    == "ChangeResourceRecordSetsResponse",
            )?;
            String::new()
        }
        "aliyun" => {
            let mut params = json!({"Format":"JSON","Version":"2015-01-09","AccessKeyId":c("access_key_id"),
                "Timestamp":iso(now)?,"SignatureMethod":"HMAC-SHA1","SignatureVersion":"1.0","SignatureNonce":nonce(true)?});
            let fields = if let Some(row) = receipt {
                json!({"Action":"DeleteDomainRecord","RecordId":row})
            } else {
                json!({"Action":"AddDomainRecord","DomainName":zone,"RR":rel,"Type":"TXT","Value":value})
            };
            params
                .as_object_mut()
                .unwrap()
                .extend(fields.as_object().unwrap().clone());
            let canonical = pairs(&params)?;
            params["Signature"] = json!(STANDARD.encode(mac1(
                &format!("{}&", c("secret_key")),
                &format!("POST&%2F&{}", encode(&canonical))
            )));
            let r = ctx.form("/", json!({}), params)?.json()?;
            check(r["Code"].is_null() && !r["RequestId"].is_null())?;
            if deleting {
                String::new()
            } else {
                id(&r["RecordId"])?
            }
        }
        "google" => {
            let path = format!(
                "/dns/v1/projects/{}/managedZones/{}/changes",
                ctx.key("project")?,
                ctx.key("managed_zone")?
            );
            let ts = now.unix_timestamp();
            let claims = json!({"iss":c("client_email"),"scope":"https://www.googleapis.com/auth/ndev.clouddns.readwrite","aud":"https://oauth2.googleapis.com/token","iat":ts,"exp":ts+600});
            let jwt = format!(
                "{}.{}",
                URL.encode(br#"{"alg":"RS256","typ":"JWT"}"#),
                URL.encode(serde_json::to_vec(&claims)?)
            );
            let sig = URL.encode(rsa(jwt.as_bytes(), c("private_key_base64"), false)?);
            let form = pairs(
                &json!({"grant_type":"urn:ietf:params:oauth:grant-type:jwt-bearer","assertion":format!("{jwt}.{sig}")}),
            )?;
            let auth = ctx
                .wire(
                    "oauth2.googleapis.com",
                    "POST",
                    "/token",
                    json!({}),
                    form.into_bytes(),
                    "application/x-www-form-urlencoded",
                    false,
                )?
                .json()?;
            let h = json!({"Authorization":format!("Bearer {}",string(&auth["access_token"])?)});
            let change = if deleting { "deletions" } else { "additions" };
            let r=ctx.json("POST",&path,h,json!({(change):[{"name":format!("{name}."),"type":"TXT","ttl":300,"rrdatas":[quoted]}]}))?;
            check(matches!(r["status"].as_str(), Some("pending" | "done")))?;
            String::new()
        }
        "oci" => {
            let region = c("region");
            let segments: Vec<_> = region.split('-').collect();
            check(
                segments.len() == 3
                    && segments.iter().all(|s| !s.is_empty())
                    && segments[..2]
                        .iter()
                        .all(|s| s.bytes().all(|b| b.is_ascii_lowercase()))
                    && segments[2].bytes().all(|b| b.is_ascii_digit()),
            )?;
            let host = format!("dns.{region}.{host}");
            let zid = c("zone_id");
            check(
                !zid.starts_with('.')
                    && zid
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
            )?;
            let path = format!("/20180115/zones/{zid}/records");
            let operation = if deleting { "REMOVE" } else { "ADD" };
            let body = serde_json::to_vec(
                &json!({"items":[{"operation":operation,"domain":name,"rtype":"TXT","ttl":60,"rdata":quoted}]}),
            )?;
            let key_id = [c("tenancy"), c("user_id"), c("fingerprint")].join("/");
            check(!key_id.contains(['"', '\\']))?;
            let date = date();
            let digest = STANDARD.encode(Sha256::digest(&body));
            let data = format!(
                "(request-target): patch {path}\nhost: {host}\ndate: {date}\ncontent-type: application/json\ncontent-length: {}\nx-content-sha256: {digest}",
                body.len()
            );
            let sig = STANDARD.encode(rsa(data.as_bytes(), c("private_key_base64"), false)?);
            let auth = format!(
                r#"Signature version="1",keyId="{key_id}",algorithm="rsa-sha256",headers="(request-target) host date content-type content-length x-content-sha256",signature="{sig}""#
            );
            ctx.wire(
                &host,
                "PATCH",
                &path,
                json!({"Authorization":auth,"Date":date,"X-Content-SHA256":digest}),
                body,
                "application/json",
                false,
            )?
            .json()?;
            String::new()
        }
        "transip" => {
            let data = serde_json::to_vec(
                &json!({"login":user,"nonce":nonce(false)?,"read_only":false,"expiration_time":"10 minutes","global_key":false}),
            )?;
            let sig = STANDARD.encode(rsa(&data, c("private_key_base64"), true)?);
            let r = ctx
                .wire(
                    host,
                    "POST",
                    "/v6/auth",
                    json!({"Signature":sig}),
                    data,
                    "application/json",
                    false,
                )?
                .json()?;
            let h = json!({"Authorization":format!("Bearer {}",string(&r["token"])?)});
            ctx.json(
                if deleting { "DELETE" } else { "POST" },
                &format!("/v6/domains/{zone}/dns"),
                h,
                json!({"dnsEntry":{"name":rel,"type":"TXT","content":value,"expire":60}}),
            )?;
            String::new()
        }
        "edgedns" => {
            let path = format!("/config-dns/v2/zones/{zone}/names/{name}/types/TXT");
            let mut edge = |method: &str, body: Vec<u8>| -> Result<Value> {
                let stamp = OffsetDateTime::now_utc().format(format_description!(
                    "[year][month][day]T[hour]:[minute]:[second]+0000"
                ))?;
                let prefix = format!(
                    "EG1-HMAC-SHA256 client_token={};access_token={};timestamp={stamp};nonce={};",
                    c("client_token"),
                    c("access_token"),
                    nonce(true)?
                );
                let digest = if body.is_empty() {
                    String::new()
                } else {
                    STANDARD.encode(Sha256::digest(&body))
                };
                let data = [method, "https", host, &path, "", &digest, &prefix].join("\t");
                let key = STANDARD.encode(mac(c("client_secret"), stamp));
                let sig = STANDARD.encode(mac(key, data));
                ctx.wire(
                    host,
                    method,
                    &path,
                    json!({"Authorization":format!("{prefix}signature={sig}")}),
                    body,
                    "application/json",
                    false,
                )?
                .json()
            };
            if deleting {
                let r = edge("GET", vec![])?;
                let item = unique(rows(&r["rdata"])?)?;
                check(item == value || item == quoted)?;
                edge("DELETE", vec![])?;
            } else {
                edge(
                    "POST",
                    serde_json::to_vec(
                        &json!({"name":name,"type":"TXT","ttl":600,"rdata":[quoted]}),
                    )?,
                )?;
            }
            String::new()
        }
        "cloudxns" => {
            let domain = ctx.key("domain_id")?;
            let mut xns = |method: &str, path: &str, data: Value| -> Result<Value> {
                use md5::Md5;
                let path = format!("/api2{path}");
                let stamp = OffsetDateTime::now_utc().format(format_description!(
                    "[weekday repr:short] [month repr:short] [day] [hour]:[minute]:[second] [year]"
                ))?;
                let body = if data.is_null() {
                    String::new()
                } else {
                    data.to_string()
                };
                let hash = format!(
                    "{:x}",
                    Md5::digest(format!(
                        "{api_key}https://{host}{path}{body}{stamp}{}",
                        c("secret")
                    ))
                );
                let r=ctx.wire(host,method,&path,json!({"API-KEY":api_key,"API-REQUEST-DATE":stamp,"API-HMAC":hash,"API-FORMAT":"json"}),body.into_bytes(),"application/json",false)?.json()?;
                check(r["code"] == 1 || r["code"] == "1")?;
                Ok(r)
            };
            if deleting {
                let response = xns(
                    "GET",
                    &format!("/record/{domain}?host_id=0&offset=0&row_num=2000"),
                    Value::Null,
                )?;
                let row =
                    unique(rows(&response["data"])?.iter().filter(|r| {
                        r["host"] == rel && r["type"] == "TXT" && r["value"] == value
                    }))?;
                xns(
                    "DELETE",
                    &format!("/record/{}/{domain}", id(&row["record_id"])?),
                    Value::Null,
                )?;
            } else {
                xns(
                    "POST",
                    "/record",
                    json!({"domain_id":domain,"host":rel,"value":value,"type":"TXT","line_id":1}),
                )?;
            }
            String::new()
        }
        "kas" | "loopia" | "namecheap" | "nicru" | "plesk" => return xml::change(ctx, receipt),
        "firstdomains" | "freedns" | "he" | "hover" | "inwx" | "strato" => {
            return sessions::change(ctx, receipt);
        }
        "rfc2136" => {
            tsig::change(ctx, deleting)?;
            String::new()
        }
        _ => return Err("unknown DNS protocol".into()),
    };
    Ok(body)
}
