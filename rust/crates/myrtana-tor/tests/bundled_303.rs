//! Task 303: the bundled Tor and lyrebird next to the executable (`{exe}\tor\tor.exe`,
//! `{exe}\tor\pluggable_transports\lyrebird.exe`). A clean Windows has neither `MYRTANA_TOR_PATH`
//! nor Tor on `PATH`: the node must find its own Tor, and the error text must stay readable.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use myrtana_tor::bridges::{ENV_BRIDGES, ENV_OBFS4_PATH, bridge_config_near, bundled_lyrebird};
use myrtana_tor::path::{ENV_TOR_PATH, Platform, bundled_tor, tor_path_near};
use myrtana_tor::texts;

const FAKE_BRIDGE: &str = "obfs4 192.0.2.1:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA iat-mode=0";

/// A fresh directory under the system temp dir, removed when the test starts.
fn fresh_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("myrtana-303-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("temp dir");
    d
}

fn write_file(p: &Path) {
    std::fs::create_dir_all(p.parent().expect("parent")).expect("dirs");
    std::fs::write(p, b"stub").expect("file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).expect("mode");
    }
}

/// An environment with only the given variables.
fn env_of(pairs: Vec<(&'static str, OsString)>) -> impl Fn(&str) -> Option<OsString> {
    move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.clone())
}

fn host_tor_name() -> &'static str {
    if cfg!(windows) { "tor.exe" } else { "tor" }
}

#[test]
fn bundled_tor_is_found_next_to_the_executable_when_nothing_else_is_set() {
    let base = fresh_dir("found");
    let exe_dir = base.join("app");
    let tor = exe_dir.join("tor").join(host_tor_name());
    write_file(&tor);
    // PATH exists but has no Tor: the bundled one must win and no `MYRTANA_TOR_PATH` is needed.
    let empty_bin = base.join("emptybin");
    std::fs::create_dir_all(&empty_bin).expect("bin");
    let env = env_of(vec![("PATH", empty_bin.into_os_string())]);
    let got = tor_path_near(Some(&exe_dir), &env, Platform::host()).expect("tor found");
    assert_eq!(got, tor);
    assert_eq!(bundled_tor(&exe_dir, Platform::host()), Some(tor));
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn explicit_tor_path_still_wins_over_the_bundled_one() {
    let base = fresh_dir("explicit");
    let exe_dir = base.join("app");
    write_file(&exe_dir.join("tor").join(host_tor_name()));
    let mine = base.join("mine").join(host_tor_name());
    write_file(&mine);
    let env = env_of(vec![(ENV_TOR_PATH, mine.clone().into_os_string())]);
    let got = tor_path_near(Some(&exe_dir), &env, Platform::host()).expect("explicit");
    assert_eq!(got, mine);
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn without_bundled_tor_or_path_the_text_is_the_readable_one() {
    let base = fresh_dir("missing");
    let exe_dir = base.join("app");
    std::fs::create_dir_all(&exe_dir).expect("app");
    let env = env_of(vec![]);
    let err = tor_path_near(Some(&exe_dir), &env, Platform::host()).expect_err("no tor");
    assert_eq!(err.text(), texts::TOR_NOT_FOUND);
    assert!(
        !err.to_string().contains(base.to_string_lossy().as_ref()),
        "no path in the text"
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn bundled_lyrebird_is_used_only_when_bridges_are_on() {
    let base = fresh_dir("lyre");
    let exe_dir = base.join("app");
    let name = if cfg!(windows) {
        "lyrebird.exe"
    } else {
        "lyrebird"
    };
    let lyre = exe_dir.join("tor").join("pluggable_transports").join(name);
    write_file(&lyre);
    assert_eq!(bundled_lyrebird(&exe_dir), Some(lyre.clone()));

    // Without bridges nothing is configured, lyrebird or not.
    let off = env_of(vec![]);
    assert!(
        bridge_config_near(Some(&exe_dir), &off)
            .expect("no bridges")
            .is_none()
    );

    // Bridges on, no MYRTANA_OBFS4_PATH: the bundled lyrebird is taken.
    let on = env_of(vec![(ENV_BRIDGES, OsString::from(FAKE_BRIDGE))]);
    let cfg = bridge_config_near(Some(&exe_dir), &on)
        .expect("bridges")
        .expect("configured");
    assert!(cfg.text.contains("ClientTransportPlugin obfs4 exec "));
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn bridges_without_any_lyrebird_keep_the_old_error() {
    let base = fresh_dir("nolyre");
    let exe_dir = base.join("app");
    std::fs::create_dir_all(&exe_dir).expect("app");
    let on = env_of(vec![(ENV_BRIDGES, OsString::from(FAKE_BRIDGE))]);
    let err = bridge_config_near(Some(&exe_dir), &on).expect_err("no lyrebird");
    assert!(err.to_string().contains(ENV_OBFS4_PATH));
    let _ = std::fs::remove_dir_all(&base);
}
