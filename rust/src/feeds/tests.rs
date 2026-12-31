use super::*;
#[test]
fn original_feed_formats_are_strict_and_deduplicate() -> Result<()> {
    for (format, column, text) in [
        ("plain", "", "192.0.2.1 ; ok\n192.0.2.1 # duplicate\n"),
        ("json", "ip", r#"{"ip":[{"ip":"192.0.2.1"}]}"#),
        ("csv", "1", "item,192.0.2.1\n"),
        (
            "ndjson",
            "cidr",
            "{\"copyright\":\"info\"}\n{\"cidr\":\"192.0.2.1\"}",
        ),
    ] {
        let list = json!({"format":format,"column":column});
        assert_eq!(parse(text.as_bytes(), &list)?, ["192.0.2.1"]);
        assert!(parse(b"invalid", &list).is_err());
    }
    let mut list = json!({"id":4,"type":"feed","url":"https://list.example.org/addresses","format":"plain","column":""});
    let token = key(&list)?;
    project(&mut list)?;
    assert!(!list.to_string().contains("example.org"));
    assert_eq!(reference(&list)?, token);
    Ok(())
}
#[test]
fn missing_external_list_denies_instead_of_ignoring_the_rule() -> Result<()> {
    use crate::access::{Decision, Policy, Reason};
    let list =
        json!({"id":2,"name":"External","type":"feed","url":"https://list.example.org/addresses"});
    let policy = Policy::current(&json!({"global_ids":[2]}), None, "admin", &[list], &[])?;
    assert_eq!(
        policy.check("192.0.2.1", 100),
        Decision::Deny(Reason::SourceUnavailable)
    );
    Ok(())
}

#[test]
fn downloads_limit_both_wire_and_expanded_bytes() -> Result<()> {
    use std::io::Write;
    let gzip = |raw: &[u8]| -> Result<Vec<u8>> {
        let mut zip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        zip.write_all(raw)?;
        Ok(zip.finish()?)
    };
    let limit = 32 * 1024;
    let bytes = vec![b'x'; limit];
    for input in [&bytes, &gzip(&bytes)?] {
        let decoded = read_download(input.as_slice(), limit)?;
        assert_eq!(decoded, bytes);
        assert!(decoded.capacity() <= limit);
        assert!(read_download(input.as_slice(), limit - 1).is_err());
    }
    let short = gzip(b"a")?;
    assert!(read_download(short.as_slice(), short.len() - 1).is_err());
    assert!(read_download(&short[..short.len() - 1], limit).is_err());
    Ok(())
}

#[test]
fn feed_parsers_bound_rows_and_skip_unselected_fields() -> Result<()> {
    let list = json!({"format":"json","column":"ip"});
    let nested = format!(
        r#"{{"noise":[{}0],"ip":["192.0.2.1",{{"ip":"192.0.2.1"}}]}}"#,
        "0,".repeat(100_000)
    );
    assert_eq!(parse(nested.as_bytes(), &list)?, ["192.0.2.1"]);
    for bad in [
        r#"{"ip":["192.0.2.1"],"ip":[]}"#,
        r#"[{"ip":"192.0.2.1","ip":"192.0.2.2"}]"#,
        r#"["192.0.2.1"]null"#,
    ] {
        assert!(parse(bad.as_bytes(), &list).is_err());
    }
    let rows = format!(r#"[{}"192.0.2.1"]"#, r#""192.0.2.1","#.repeat(MAX_ENTRIES));
    assert!(parse(rows.as_bytes(), &list).is_err());
    let csv = json!({"format":"csv","column":1});
    let wide = format!(
        "\"{}\nnext\",192.0.2.1,{}\r\nitem,192.0.2.2",
        "a".repeat(9000),
        ",".repeat(90_000)
    );
    assert_eq!(parse(wide.as_bytes(), &csv)?, ["192.0.2.1", "192.0.2.2"]);
    assert!(parse(b"a,192.0.2.1\nb", &csv).is_err());
    assert!(parse(format!("x,{}", "x".repeat(4097)).as_bytes(), &csv).is_err());
    Ok(())
}
