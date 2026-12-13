//! Task 240 (addition): the LIVE exit of the node's Tor process, with the REAL `tor.exe`.
//!
//! One node is opened over the real tor; the tor processes that are children of THIS test
//! process and run the executable from `MYRTANA_TOR_PATH` are found (PowerShell, CIM) and killed
//! by PID only (never by image name: another tor of the machine is never touched). Then
//! `CoreState::tor_running()` and `net_status().tor` must become `false`, and `close_node` must
//! finish with `ok`.
//!
//! Run: MYRTANA_TOR_PATH=... cargo test -p myrtana-core --test live_tor_exit_240 -- --ignored --test-threads=1
//! Without `MYRTANA_TOR_PATH` it FAILS (it is not skipped). PIDs and paths are never printed.
mod support_238;

use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use myrtana_core::commands::{CoreState, dispatcher};
use myrtana_core::node::StoreAccess;
use myrtana_crypto::Key32;
use myrtana_ipc::{Dispatcher, Json, Map};
use support_238::{FastStores, TempDir, code_of, s, sha256, test_rng, window};

const TOR_PATH_ENV: &str = "MYRTANA_TOR_PATH";
const PASSWORD: &str = "password-synthetic-live-tor-exit-240";
const SEEN_TIMEOUT: Duration = Duration::from_secs(10);
const CLOSE_TIMEOUT: Duration = Duration::from_secs(30);

fn tor_exe() -> PathBuf {
    let raw = std::env::var(TOR_PATH_ENV).unwrap_or_else(|_| {
        panic!(
            "{TOR_PATH_ENV} is not set: this live test needs the real tor executable, e.g. \
             {TOR_PATH_ENV}=\"C:/Program Files/Myrtana/tor/tor.exe\" (it is NOT skipped)"
        )
    });
    let path = PathBuf::from(raw.trim());
    assert!(
        path.is_file(),
        "{TOR_PATH_ENV} does not point to a file: the live test cannot run"
    );
    path
}

fn random_seed(tag: &str) -> [u8; 32] {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock is after 1970")
        .as_nanos();
    sha256(format!("live-tor-exit-240-{tag}-{}-{nanos}", std::process::id()).as_bytes())
}

fn call(disp: &Dispatcher, cmd: &str, args: &[(&str, Json)]) -> String {
    let mut m = Map::new();
    for (k, v) in args {
        m.insert(*k, v.clone());
    }
    m.insert("cmd", Json::Str(cmd.to_owned()));
    let data = Json::Obj(m).write().into_bytes();
    String::from_utf8(disp.handle(&data, Some(&window()))).expect("reply is UTF-8")
}

/// Path comparison form: lower case, one kind of slash, no surrounding spaces or quotes.
fn norm(p: &str) -> String {
    p.trim().trim_matches('"').replace('\\', "/").to_lowercase()
}

/// PIDs of the children of this process whose executable is `exe` (normalized comparison).
fn child_tor_pids(exe: &str) -> Vec<u32> {
    let script = format!(
        "Get-CimInstance Win32_Process -Filter 'ParentProcessId={}' | ForEach-Object {{ \
         $_.ProcessId.ToString() + '|' + $_.ExecutablePath }}",
        std::process::id()
    );
    let out = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .expect("run powershell");
    assert!(out.status.success(), "the PowerShell query failed");
    let want = norm(exe);
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let (pid, path) = line.split_once('|')?;
            (norm(path) == want).then(|| pid.trim().parse::<u32>().ok())?
        })
        .collect()
}

#[test]
#[ignore = "needs the real tor.exe: MYRTANA_TOR_PATH=... cargo test -p myrtana-core --test live_tor_exit_240 -- --ignored --test-threads=1"]
fn live_tor_killed_is_seen_by_the_node() {
    let exe = tor_exe();
    let dir = TempDir::new();
    let path = dir.0.join("live.db");
    FastStores
        .create(
            &path,
            PASSWORD,
            &Key32::from_array(random_seed("ik")),
            &Key32::from_array(random_seed("onion")),
            &[3u8; 16],
            &[4u8; myrtana_crypto::aead::NONCE_LEN],
        )
        .expect("create the store with random node seeds");
    let state = Arc::new(CoreState::with_stores_and_default_tor(
        Arc::new(FastStores),
        test_rng(2403),
    ));
    state.set_store_path(Some(path));
    state.journal().set_sink(None);
    let disp = dispatcher(Arc::clone(&state));

    let rep = call(&disp, "open_node", &[("password", s(PASSWORD))]);
    assert_eq!(code_of(&rep), "ok", "open_node");
    assert!(state.node_open(), "the node is open");
    assert!(state.tor_running(), "tor_running right after open_node");

    let pids = child_tor_pids(&exe.to_string_lossy());
    println!("child tor processes found: {}", pids.len());
    assert!(
        !pids.is_empty(),
        "no child tor process of this test process runs the executable of {TOR_PATH_ENV}"
    );
    // only these PIDs, never an image name: other tor processes of the machine stay untouched
    for pid in &pids {
        let st = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/F"])
            .output()
            .expect("run taskkill")
            .status;
        assert!(st.success(), "taskkill of a child tor failed");
    }

    let t = Instant::now();
    while state.tor_running() && t.elapsed() < SEEN_TIMEOUT {
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(
        !state.tor_running(),
        "tor_running is still true {SEEN_TIMEOUT:?} after the tor was killed"
    );
    assert!(
        !state.net_status().tor,
        "net_status.tor is still true after the tor was killed"
    );

    let t = Instant::now();
    let rep = call(&disp, "close_node", &[]);
    assert_eq!(code_of(&rep), "ok", "close_node after the tor exit");
    assert!(!state.node_open(), "the node is closed");
    assert!(
        t.elapsed() < CLOSE_TIMEOUT,
        "close_node took {:?}",
        t.elapsed()
    );
}
