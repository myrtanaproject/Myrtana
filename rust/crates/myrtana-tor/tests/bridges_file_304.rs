//! Task 304: the bridges saved by the window (`%LOCALAPPDATA%\Myrtana\bridges.txt`), the check of
//! the Tor connection without bridges, and the errors of a bad bridge text. No network is used:
//! the check is given a tor path that does not exist.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use myrtana_tor::bridges::{
    ENV_BRIDGES, ENV_OBFS4_PATH, bridge_config_near, bridges_file_with, read_bridges_file,
    save_bridges_with,
};
use myrtana_tor::check::check_tor_connection;

const BRIDGE_A: &str = "obfs4 192.0.2.1:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA iat-mode=0";
const BRIDGE_B: &str = "obfs4 192.0.2.2:443 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB cert=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB iat-mode=0";

fn fresh_base(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("myrtana-304-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("temp dir");
    d
}

/// The environment of the test. The data folder is `LOCALAPPDATA` on Windows and `XDG_DATA_HOME`
/// elsewhere, so a `LOCALAPPDATA` value is given as `XDG_DATA_HOME` too.
fn env_of(pairs: Vec<(&'static str, OsString)>) -> impl Fn(&str) -> Option<OsString> {
    let mut all = pairs.clone();
    for (n, v) in &pairs {
        if *n == "LOCALAPPDATA" {
            all.push(("XDG_DATA_HOME", v.clone()));
        }
    }
    move |k: &str| all.iter().find(|(n, _)| *n == k).map(|(_, v)| v.clone())
}

/// A lyrebird stub next to the program (`<exe_dir>/tor/pluggable_transports/lyrebird[.exe]`).
fn put_lyrebird(exe_dir: &Path) {
    let name = if cfg!(windows) {
        "lyrebird.exe"
    } else {
        "lyrebird"
    };
    let p = exe_dir.join("tor").join("pluggable_transports").join(name);
    std::fs::create_dir_all(p.parent().expect("parent")).expect("dirs");
    std::fs::write(&p, b"stub").expect("stub");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).expect("mode");
    }
}

#[test]
fn saved_bridges_are_read_back_and_used_without_the_variable() {
    let base = fresh_base("save");
    let exe_dir = base.join("app");
    put_lyrebird(&exe_dir);
    let local = base.join("local");
    let env = env_of(vec![("LOCALAPPDATA", local.clone().into_os_string())]);
    let text = format!("{BRIDGE_A}\n{BRIDGE_B}\n");
    save_bridges_with(&env, Some(&exe_dir), &text).expect("saved");

    let file = bridges_file_with(&env).expect("file path");
    assert_eq!(file, local.join("Myrtana").join("bridges.txt"));
    assert!(read_bridges_file(&env).contains(BRIDGE_B));

    let cfg = bridge_config_near(Some(&exe_dir), &env)
        .expect("config")
        .expect("bridges on");
    assert_eq!(cfg.bridges, vec![BRIDGE_A.to_owned(), BRIDGE_B.to_owned()]);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn the_environment_variable_wins_over_the_saved_file() {
    let base = fresh_base("envwins");
    let exe_dir = base.join("app");
    put_lyrebird(&exe_dir);
    let local = base.join("local");
    let saved_env = env_of(vec![("LOCALAPPDATA", local.clone().into_os_string())]);
    save_bridges_with(&saved_env, Some(&exe_dir), BRIDGE_A).expect("saved");

    let env = env_of(vec![
        ("LOCALAPPDATA", local.into_os_string()),
        (ENV_BRIDGES, OsString::from(BRIDGE_B)),
    ]);
    let cfg = bridge_config_near(Some(&exe_dir), &env)
        .expect("config")
        .expect("bridges on");
    assert_eq!(cfg.bridges, vec![BRIDGE_B.to_owned()]);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn a_bad_line_gives_its_number_and_not_its_text() {
    let base = fresh_base("badline");
    let exe_dir = base.join("app");
    put_lyrebird(&exe_dir);
    let env = env_of(vec![("LOCALAPPDATA", base.join("local").into_os_string())]);
    let bad = format!("{BRIDGE_A}\nobfs4 SECRETTEXT\u{1}\n");
    let err = save_bridges_with(&env, Some(&exe_dir), &bad).expect_err("bad line");
    let msg = err.to_string();
    assert!(msg.contains('2'), "the line number is named: {msg}");
    assert!(
        !msg.contains("SECRETTEXT"),
        "the text of the line is not shown: {msg}"
    );
    assert!(
        !base
            .join("local")
            .join("Myrtana")
            .join("bridges.txt")
            .exists()
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn saving_without_lyrebird_is_a_readable_error() {
    let base = fresh_base("nolyre");
    let exe_dir = base.join("app");
    std::fs::create_dir_all(&exe_dir).expect("app");
    let env = env_of(vec![("LOCALAPPDATA", base.join("local").into_os_string())]);
    let err = save_bridges_with(&env, Some(&exe_dir), BRIDGE_A).expect_err("no lyrebird");
    assert!(err.to_string().contains("lyrebird"), "{err}");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn an_explicit_obfs4_path_is_accepted_for_saving() {
    let base = fresh_base("explicit");
    let stub = base.join("my-lyrebird");
    std::fs::write(&stub, b"stub").expect("stub");
    let env = env_of(vec![
        ("LOCALAPPDATA", base.join("local").into_os_string()),
        (ENV_OBFS4_PATH, stub.into_os_string()),
    ]);
    save_bridges_with(&env, None, BRIDGE_A).expect("saved with explicit client");
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn the_connection_check_reports_false_for_a_tor_that_does_not_start() {
    let base = fresh_base("check");
    let missing = base.join("no-such-tor");
    assert!(!check_tor_connection(Some(missing)));
    let _ = std::fs::remove_dir_all(&base);
}
