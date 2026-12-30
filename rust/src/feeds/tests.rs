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
