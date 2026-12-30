use std::{env, fs, path::PathBuf};

fn main() {
    println!("cargo:rerun-if-env-changed=TW_RUNTIME_DIR");
    println!("cargo:rerun-if-changed=build.rs");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("runtime.rs");
    let Some(base) = env::var_os("TW_RUNTIME_DIR") else {
        fs::write(out, "const PAYLOAD: Option<(&[u8], &str)> = None;").unwrap();
        return;
    };
    let target = env::var("TARGET").unwrap();
    let input = |suffix: &str| {
        let path = PathBuf::from(&base).join(format!("{target}.{suffix}"));
        println!("cargo:rerun-if-changed={}", path.display());
        path.canonicalize()
            .expect("run packaging/prepare_native_tools.py before building")
    };
    let archive = input("tar.gz");
    let manifest = input("json");
    fs::write(out, format!(
        "const PAYLOAD: Option<(&[u8], &str)> = Some((include_bytes!({archive:?}), include_str!({manifest:?})));"
    )).unwrap();
}
