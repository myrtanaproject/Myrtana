// Build script (task 290): embeds the application icon into the Windows executable
// with the Windows SDK resource compiler `rc.exe`. No extra crates are used.
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn find_rc() -> Option<PathBuf> {
    if let Ok(p) = env::var("RC_EXE") {
        return Some(PathBuf::from(p));
    }
    let base = PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let mut best: Option<PathBuf> = None;
    for entry in fs::read_dir(&base).ok()?.flatten() {
        let rc = entry.path().join("x64").join("rc.exe");
        if rc.is_file() {
            best = Some(rc);
        }
    }
    best
}

fn main() {
    println!("cargo:rerun-if-changed=assets/app/myrtana.ico");
    println!("cargo:rerun-if-changed=build.rs");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let out = PathBuf::from(env::var("OUT_DIR").expect("out dir"));
    let ico = manifest.join("assets").join("app").join("myrtana.ico");
    let rc_file = out.join("app.rc");
    let res_file = out.join("app.res");
    let text = format!(
        "1 ICON \"{}\"\n",
        ico.display().to_string().replace('\\', "\\\\")
    );
    fs::write(&rc_file, text).expect("write .rc");
    match find_rc() {
        Some(rc) => {
            let status = Command::new(&rc)
                .arg("/nologo")
                .arg(format!("/fo{}", res_file.display()))
                .arg(&rc_file)
                .status()
                .expect("run rc.exe");
            if !status.success() {
                panic!("rc.exe failed while embedding the application icon");
            }
            println!("cargo:rustc-link-arg-bins={}", res_file.display());
        }
        None => {
            println!("cargo:warning=rc.exe not found: the application icon is not embedded");
        }
    }
}
