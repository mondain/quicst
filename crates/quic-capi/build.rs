fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // .cargo/config.toml sets this, but cargo only reads it when run from inside the checkout:
    // `cargo build --manifest-path` from elsewhere silently gets the slow entropy source.
    println!("cargo:rerun-if-env-changed=AWS_LC_SYS_NO_JITTER_ENTROPY");
    if std::env::var("AWS_LC_SYS_NO_JITTER_ENTROPY").as_deref() != Ok("1") {
        println!(
            "cargo:warning=AWS_LC_SYS_NO_JITTER_ENTROPY is not 1: each process will spend about \
             34 ms seeding CPU jitter entropy on its first random number"
        );
    }
    // Without this a macOS dylib is named after the directory cargo built it in, and a program
    // linked to it looks for it there. @rpath lets the program say where it is.
    if std::env::var("CARGO_CFG_TARGET_VENDOR").as_deref() == Ok("apple") {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-install_name,@rpath/libquic_capi.dylib");
    }
}
