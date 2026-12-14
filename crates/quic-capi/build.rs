fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // Without this a macOS dylib is named after the directory cargo built it in, and a program
    // linked to it looks for it there. @rpath lets the program say where it is.
    if std::env::var("CARGO_CFG_TARGET_VENDOR").as_deref() == Ok("apple") {
        println!("cargo:rustc-cdylib-link-arg=-Wl,-install_name,@rpath/libquic_capi.dylib");
    }
}
