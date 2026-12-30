use super::{native::*, *};
use roxmltree::{Document, Node};
pub(super) fn parse(data: &[u8]) -> Result<Document<'_>> {
    let s = std::str::from_utf8(data)?;
    check(!s.contains("<!DOCTYPE"))?;
    Ok(Document::parse_with_options(
        s,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 100_000,
            ..Default::default()
        },
    )
    .map_err(|_| "invalid provider XML")?)
}
fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
fn text<'a>(node: Node<'a, '_>, tag: &str) -> Option<&'a str> {
    node.children().find(|n| n.has_tag_name(tag))?.text()
}
fn member<'a, 'b>(node: Node<'a, 'b>, key: &str) -> Option<Node<'a, 'b>> {
    node.children()
        .find(|n| n.has_tag_name("item") && text(*n, "key") == Some(key))?
        .children()
        .find(|n| n.has_tag_name("value"))
}
fn kas<'a, 'b>(doc: &'a Document<'b>, key: &str) -> Option<Node<'a, 'b>> {
    doc.descendants().find_map(|n| member(n, key))
}
fn string_value(node: Node<'_, '_>) -> String {
    node.descendants()
        .filter(Node::is_text)
        .filter_map(|n| n.text())
        .collect::<String>()
        .trim()
        .to_owned()
}

pub(super) fn change(ctx: &mut Context<'_>, receipt: Option<&str>) -> Result<String> {
    let (zone, rel, value, host) = (ctx.zone, ctx.rel, ctx.value, ctx.host);
    let username = ctx.c("username");
    let password = ctx.c("password");
    match ctx.slug {
        "plesk" => {
            let (action, fields) = if let Some(row) = receipt {
                (
                    "del_rec",
                    format!("<filter><id>{}</id></filter>", row.parse::<u64>()?),
                )
            } else {
                (
                    "add_rec",
                    format!(
                        "<site-id>{}</site-id><type>TXT</type><host>{rel}</host><value>{value}</value>",
                        ctx.c("site_id").parse::<u64>()?
                    ),
                )
            };
            let data = format!("<packet><dns><{action}>{fields}</{action}></dns></packet>");
            let r = ctx.wire(
                host,
                "POST",
                "/enterprise/control/agent.php",
                json!({"HTTP_AUTH_LOGIN":username,"HTTP_AUTH_PASSWD":password}),
                data.into_bytes(),
                "text/xml",
                false,
            )?;
            let doc = parse(&r.body)?;
            let op = unique(doc.descendants().filter(|n| n.has_tag_name(action)))?;
            check(
                !doc.descendants().any(|n| n.has_tag_name("errcode"))
                    && op
                        .descendants()
                        .any(|n| n.has_tag_name("status") && n.text() == Some("ok")),
            )?;
            if receipt.is_none() {
                return Ok(unique(op.descendants().filter(|n| n.has_tag_name("id")))?
                    .text()
                    .ok_or("missing id")?
                    .parse::<u64>()?
                    .to_string());
            }
        }
        "namecheap" => {
            let (sld, tld) = zone.split_once('.').ok_or("missing TLD")?;
            let auth = json!({"ApiUser":ctx.c("api_user"),"ApiKey":ctx.c("api_key"),"UserName":username,"ClientIp":ctx.c("client_ip"),"SLD":sld,"TLD":tld});
            let mut command = |action: &str, mut fields: Value| -> Result<Vec<u8>> {
                fields
                    .as_object_mut()
                    .ok_or("invalid form")?
                    .extend(auth.as_object().unwrap().clone());
                fields["Command"] = json!(format!("namecheap.domains.dns.{action}"));
                let r = ctx.form("/xml.response", json!({}), fields)?;
                check(parse(&r.body)?.root_element().attribute("Status") == Some("OK"))?;
                Ok(r.body)
            };
            let mut hosts = || -> Result<Vec<[String; 4]>> {
                let b = command("getHosts", json!({}))?;
                let doc = parse(&b)?;
                let result = unique(
                    doc.descendants()
                        .filter(|n| n.has_tag_name("DomainDNSGetHostsResult")),
                )?;
                check(
                    result
                        .attribute("IsUsingOurDNS")
                        .is_some_and(|s| s.eq_ignore_ascii_case("true")),
                )?;
                result
                    .children()
                    .filter(Node::is_element)
                    .map(|row| {
                        let attr = |k: &str| {
                            row.attribute(k)
                                .map(String::from)
                                .ok_or("incomplete DNS record")
                        };
                        check(row.has_tag_name("host"))?;
                        Ok([attr("Name")?, attr("Type")?, attr("Address")?, attr("TTL")?])
                    })
                    .collect()
            };
            let before = hosts()?;
            check(
                before
                    .iter()
                    .all(|r| r[1] == "TXT" && r[0].starts_with("_acme-challenge")),
            )?;
            let mut after = before.clone();
            if receipt.is_some() {
                let pos = unique(
                    after
                        .iter()
                        .enumerate()
                        .filter(|(_, r)| r[0] == rel && r[2] == value)
                        .map(|(i, _)| i),
                )?;
                after.remove(pos);
            } else {
                check(!before.iter().any(|r| r[0] == rel))?;
                after.push([rel.into(), "TXT".into(), value.into(), "300".into()]);
            }
            check(hosts()? == before)?;
            let mut fields = json!({});
            for (index, row) in after.iter().enumerate() {
                for (key, v) in ["HostName", "RecordType", "Address", "TTL"].iter().zip(row) {
                    fields[format!("{key}{}", index + 1)] = json!(v);
                }
            }
            let data = command("setHosts", fields)?;
            check(parse(&data)?.descendants().any(|n| {
                n.has_tag_name("DomainDNSSetHostsResult")
                    && n.attribute("IsSuccess")
                        .is_some_and(|s| s.eq_ignore_ascii_case("true"))
            }))?;
        }
        "nicru" => {
            let token=ctx.form("/oauth/token",json!({"Authorization":signing::basic(ctx.c("client_id"),ctx.c("client_secret"))}),
                json!({"grant_type":"password","username":username,"password":password,"scope":ctx.c("scope")}))?.json()?;
            let h = json!({"Authorization":format!("Bearer {}",string(&token["access_token"])?)});
            let base = format!("/dns-master/services/{}/zones/{zone}", ctx.key("service")?);
            let path = format!("{base}/records");
            let mut nic = |verb: &str, path: &str, data: String| -> Result<Vec<u8>> {
                let r = ctx.wire(
                    host,
                    verb,
                    path,
                    h.clone(),
                    data.into_bytes(),
                    "application/xml",
                    false,
                )?;
                check(text(parse(&r.body)?.root_element(), "status") == Some("success"))?;
                Ok(r.body)
            };
            if receipt.is_some() {
                let b = nic("GET", &path, String::new())?;
                let doc = parse(&b)?;
                let row = unique(doc.descendants().filter(|r| {
                    r.has_tag_name("rr")
                        && text(*r, "name") == Some(rel)
                        && text(*r, "type") == Some("TXT")
                        && r.children()
                            .filter(|n| n.has_tag_name("txt"))
                            .flat_map(|t| t.children().filter(|n| n.has_tag_name("string")))
                            .map(|n| n.text())
                            .eq([Some(value)])
                }))?;
                let item = row.attribute("id").ok_or("missing record identifier")?;
                check(code(item))?;
                nic("DELETE", &format!("{path}/{item}"), String::new())?;
            } else {
                nic(
                    "PUT",
                    &path,
                    format!(
                        "<request><rr-list><rr><name>{rel}</name><ttl>300</ttl><type>TXT</type><txt><string>{value}</string></txt></rr></rr-list></request>"
                    ),
                )?;
            }
            nic("POST", &format!("{base}/commit"), String::new())?;
        }
        "kas" => {
            let mut call = |action: &str, params: Value| -> Result<Vec<u8>> {
                let data=escape(&json!({"KasUser":username,"KasAuthType":"plain","KasAuthData":password,"KasRequestType":action,"KasRequestParams":params}).to_string());
                let xml = format!(
                    r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><n:KasApi xmlns:n="urn:xmethodsKasApi"><Params>{data}</Params></n:KasApi></s:Body></s:Envelope>"#
                );
                let r = ctx.wire(
                    host,
                    "POST",
                    "/soap/KasApi.php",
                    json!({"SOAPAction":"\"urn:xmethodsKasApi#KasApi\""}),
                    xml.into_bytes(),
                    "text/xml",
                    false,
                )?;
                let doc = parse(&r.body)?;
                check(kas(&doc, "ReturnString").and_then(|n| n.text()) == Some("TRUE"))?;
                if action == "get_dns_settings"
                    && let Some(s) = kas(&doc, "KasFloodDelay")
                        .and_then(|n| n.text())
                        .and_then(|s| s.parse::<f64>().ok())
                        .filter(|s| *s > 0.0)
                {
                    std::thread::sleep(std::time::Duration::from_secs_f64(s.min(10.0)));
                }
                Ok(r.body)
            };
            let owner = format!("{zone}.");
            if receipt.is_some() {
                let b = call("get_dns_settings", json!({"zone_host":owner}))?;
                let doc = parse(&b)?;
                let records = kas(&doc, "ReturnInfo").ok_or("no records")?;
                let row = unique(records.children().filter(|n| {
                    n.has_tag_name("item")
                        && [
                            ("record_name", rel),
                            ("record_type", "TXT"),
                            ("record_data", value),
                        ]
                        .iter()
                        .all(|(k, v)| member(*n, k).and_then(|r| r.text()) == Some(*v))
                }))?;
                let record = member(row, "record_id")
                    .and_then(|n| n.text())
                    .ok_or("missing record")?;
                check(code(record))?;
                call("delete_dns_settings", json!({"record_id":record}))?;
            } else {
                call(
                    "add_dns_settings",
                    json!({"zone_host":owner,"record_name":rel,"record_type":"TXT","record_aux":"0","record_data":value}),
                )?;
            }
        }
        "loopia" => {
            let mut rpc = |method: &str, extra: Option<String>| -> Result<Vec<u8>> {
                let args = [username, password, zone, rel]
                    .into_iter()
                    .map(|s| format!("<string>{}</string>", escape(s)))
                    .chain(extra)
                    .map(|s| format!("<param><value>{s}</value></param>"))
                    .collect::<String>();
                let xml = format!(
                    "<methodCall><methodName>{method}</methodName><params>{args}</params></methodCall>"
                );
                let r = ctx.wire(
                    host,
                    "POST",
                    "/RPCSERV",
                    json!({}),
                    xml.into_bytes(),
                    "text/xml",
                    false,
                )?;
                let doc = parse(&r.body)?;
                let param = unique(doc.descendants().filter(|n| n.has_tag_name("param")))?;
                let val = unique(param.children().filter(|n| n.has_tag_name("value")))?;
                if method != "getZoneRecords" {
                    check(string_value(val) == "OK")?;
                }
                Ok(r.body)
            };
            if receipt.is_some() {
                let b = rpc("getZoneRecords", None)?;
                let doc = parse(&b)?;
                let row = unique(
                    doc.descendants()
                        .filter(|n| n.has_tag_name("struct"))
                        .map(|row| {
                            row.children()
                                .filter(|n| n.has_tag_name("member"))
                                .filter_map(|m| {
                                    Some((
                                        text(m, "name")?.into(),
                                        string_value(
                                            m.children().find(|n| n.has_tag_name("value"))?,
                                        ),
                                    ))
                                })
                                .collect::<Fields>()
                        })
                        .filter(|m| {
                            m.get("type").is_some_and(|v| v == "TXT")
                                && m.get("rdata").is_some_and(|v| v == value)
                        }),
                )?;
                let record = row
                    .get("record_id")
                    .ok_or("missing record")?
                    .parse::<u64>()?;
                rpc("removeZoneRecord", Some(format!("<int>{record}</int>")))?;
            } else {
                let fields = [
                    ("type", "TXT", "string"),
                    ("ttl", "300", "int"),
                    ("priority", "0", "int"),
                    ("rdata", value, "string"),
                    ("record_id", "0", "int"),
                ]
                .iter()
                .map(|(key, v, tag)| {
                    format!("<member><name>{key}</name><value><{tag}>{v}</{tag}></value></member>")
                })
                .collect::<String>();
                rpc("addZoneRecord", Some(format!("<struct>{fields}</struct>")))?;
            }
        }
        _ => return Err("unknown XML protocol".into()),
    }
    Ok(String::new())
}
