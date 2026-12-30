use std::path::Path;
pub(super) fn command() -> ysnp::Result<()> {
    let args = std::env::args().skip(2).collect::<Vec<_>>();
    let reviewed = match args.as_slice() {
        [op] if op == "preview" => None,
        [op, token] if op == "import" => Some(token.as_str()),
        _ => return Err("Usage: ysnp-management migrate preview | import SNAPSHOT_SHA256".into()),
    };
    let summary = ysnp::npm::run(Path::new("/migration"), Path::new("/data"), reviewed)?;
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}
