use std::path::Path;
fn main() -> ysnp::Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let reviewed = match args.as_slice() {
        [op] if op == "preview" => None,
        [op, token] if op == "import" => Some(token.as_str()),
        _ => return Err("Usage: ysnp-migrate preview | import SNAPSHOT_SHA256".into()),
    };
    let summary = ysnp::npm::run(Path::new("/migration"), Path::new("/data"), reviewed)?;
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}
