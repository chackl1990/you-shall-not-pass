use std::{env, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=RUSTC");
    let output = Command::new(env::var_os("RUSTC").expect("Cargo supplies RUSTC"))
        .arg("--version")
        .output()
        .expect("read compiler version");
    let text = std::str::from_utf8(&output.stdout).expect("compiler version");
    let version = text.split_whitespace().nth(1).expect("compiler version");
    assert!(
        output.status.success()
            && version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b))
    );
    println!("cargo:rustc-env=YSNP_RUST_VERSION={version}");
}
