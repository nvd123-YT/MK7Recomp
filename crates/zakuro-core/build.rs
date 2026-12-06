use std::path::{Path, PathBuf};

fn collect_c_files(directory: &Path, output: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(directory)
        .unwrap_or_else(|error| panic!("could not read {}: {error}", directory.display()));
    for entry in entries {
        let entry = entry.expect("read SDK directory entry");
        let path = entry.path();
        if path.is_dir() {
            collect_c_files(&path, output);
        } else if path.extension().is_some_and(|extension| extension == "c") {
            println!("cargo:rerun-if-changed={}", path.display());
            output.push(path);
        }
    }
}

fn main() {
    // Keep the example stack large enough on Windows, as the original build
    // script did before the RecompAchievements C SDK was added.
    let windows = std::env::var("CARGO_CFG_TARGET_FAMILY").is_ok_and(|family| family == "windows");
    if windows {
        let stack = 8 << 20;
        match std::env::var("CARGO_CFG_TARGET_ENV").as_deref() {
            Ok("msvc") => println!("cargo:rustc-link-arg-examples=/STACK:{stack}"),
            _ => println!("cargo:rustc-link-arg-examples=-Wl,--stack,{stack}"),
        }
    }

    let manifest = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("manifest directory"));
    let sdk = manifest.join("../../vendor/recomp-achievements/sdk");
    let cjson = sdk.join("third_party/cjson");
    let rcheevos = sdk.join("third_party/rcheevos");
    let mut sources = Vec::new();

    collect_c_files(&sdk.join("src"), &mut sources);
    collect_c_files(&cjson, &mut sources);
    collect_c_files(&rcheevos.join("src/runtime"), &mut sources);
    collect_c_files(&rcheevos.join("src/util"), &mut sources);

    let mut build = cc::Build::new();
    build
        .include(sdk.join("include"))
        .include(&cjson)
        .include(rcheevos.join("include"))
        .include(rcheevos.join("src/runtime"))
        .include(rcheevos.join("src/util"))
        .files(sources)
        .flag_if_supported("-std=c99")
        .warnings(false)
        .compile("rl_achievements");
}
