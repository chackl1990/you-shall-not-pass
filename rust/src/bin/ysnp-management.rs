use std::path::Path;
fn main() -> ysnp::Result<()> {
    match std::env::args().nth(1).as_deref() {
        Some("check-store") => println!(
            "Verified {} records",
            ysnp::store::inspect(Path::new("/data"))?
        ),
        Some("check-landlock") => ysnp::isolation::probe_landlock()?,
        Some("check-seccomp") => ysnp::isolation::probe_seccomp()?,
        _ => return Err("Use check-store, check-landlock or check-seccomp".into()),
    }
    Ok(())
}
