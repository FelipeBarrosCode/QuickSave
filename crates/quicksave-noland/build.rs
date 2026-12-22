// SPDX-License-Identifier: GPL-3.0-only
fn main() {
    println!("cargo:rerun-if-changed=src/managed_curl.c");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos")
        && std::env::var_os("CARGO_FEATURE_FASTSTORE_STAGING").is_some()
    {
        cc::Build::new()
            .file("src/managed_curl.c")
            .compile("managed_curl");
        println!("cargo:rustc-link-lib=curl");
    }
}
