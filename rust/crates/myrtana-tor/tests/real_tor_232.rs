//! Task 232, stages 6.1-6.2: integration tests against a REAL tor process. They are all
//! `#[ignore]`: they need an installed tor (MYRTANA_TOR_PATH or tor in an absolute PATH entry,
//! version 0.4.9.16 or newer) and are run explicitly:
//!
//!   cargo test -p myrtana-tor -- --ignored
//!
//! They never skip silently: with `--ignored` and no tor, the first test fails with the
//! `tor_path` error text. The tor started here has `DisableNetwork 1` (nothing is published to
//! the Tor network), no SocksPort, a ControlPort on a free loopback port, `CookieAuthentication 1`
//! and a DataDirectory in a temporary tree under `target/tmp`; it is killed when the test ends.
//! The ADD_ONION key is a synthetic expanded ed25519 secret (a clamped scalar and a filler
//! prefix), not a key of anyone.
//!
//! STATUS: written and compiled, NOT RUN in the environment the task was prepared in (no tor
//! installed there). Their expectations about real tor (the duplicate-address refusal code, the
//! lifetime of the connection after a refused AUTHENTICATE) come from control-spec.txt, not from
//! an observed run.

mod support_232;

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use myrtana_tor::control::{ControlConnection, add_onion, authenticate_safecookie};
use myrtana_tor::onion::build_add_onion_command;
use myrtana_tor::path::tor_path;
use myrtana_tor::safecookie::{COOKIE_FILE, NONCE_LEN};
use myrtana_tor::version::{parse_version, require_min_version};
use support_232::Tree;

struct RunningTor {
    child: Child,
    _tree: Tree,
    port: u16,
    data_dir: PathBuf,
}

impl Drop for RunningTor {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    l.local_addr().expect("addr").port()
}

fn fwd(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

fn start_tor() -> RunningTor {
    let tor = tor_path().expect("tor must be installed for the --ignored tests");
    let tree = Tree::new("");
    let data_dir = tree.base.join("data");
    let port = free_port();
    let torrc = format!(
        "DataDirectory {}\nControlPort 127.0.0.1:{port}\nCookieAuthentication 1\nSocksPort 0\n\
         DisableNetwork 1\nLog notice file {}\n",
        fwd(&data_dir),
        fwd(&tree.base.join("notice.log"))
    );
    let torrc_path = tree.base.join("torrc");
    std::fs::write(&torrc_path, torrc).expect("torrc");
    let child = Command::new(tor)
        .arg("-f")
        .arg(&torrc_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("start tor");
    RunningTor {
        child,
        _tree: tree,
        port,
        data_dir,
    }
}

fn connect(t: &mut RunningTor) -> ControlConnection {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if let Ok(c) = ControlConnection::connect_local(t.port, Duration::from_secs(10)) {
            return c;
        }
        if let Ok(Some(status)) = t.child.try_wait() {
            panic!("tor exited early: {status}");
        }
        assert!(
            Instant::now() < deadline,
            "tor does not respond on the control port"
        );
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// A nonce from std's random hasher keys (the crate has no random source; a test needs none better).
fn fill_nonce(n: &mut [u8; NONCE_LEN]) {
    for chunk in n.chunks_mut(8) {
        let v = RandomState::new().build_hasher().finish();
        chunk.copy_from_slice(&v.to_le_bytes()[..chunk.len()]);
    }
}

fn b64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// A synthetic expanded ed25519 secret key: 32 clamped scalar bytes and a 32-byte prefix.
fn synthetic_key_b64() -> String {
    let mut k = [0u8; 64];
    for (i, b) in k.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(29).wrapping_add(7);
    }
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    b64(&k)
}

#[test]
#[ignore = "нужен установленный Tor; запуск: cargo test -p myrtana-tor -- --ignored"]
fn real_tor_is_found_and_new_enough() {
    let tor = tor_path().expect("tor must be installed for the --ignored tests");
    let out = Command::new(tor)
        .arg("--version")
        .output()
        .expect("run tor");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let v = parse_version(&text).expect("tor prints `Tor version A.B.C.D`");
    require_min_version(&v).expect("tor 0.4.9.16 or newer");
}

#[test]
#[ignore = "нужен установленный Tor; запуск: cargo test -p myrtana-tor -- --ignored"]
fn real_tor_safecookie_then_add_onion() {
    let mut t = start_tor();
    let cookie_path = t.data_dir.join(COOKIE_FILE);
    let mut conn = connect(&mut t);
    // the cookie file appears a moment after the port opens: authenticate_safecookie waits for it
    authenticate_safecookie(
        &mut conn,
        &cookie_path,
        Duration::from_secs(30),
        &mut fill_nonce,
    )
    .expect("SAFECOOKIE with the real cookie");

    let key = synthetic_key_b64();
    let cmd = build_add_onion_command(&key, &[(80, "127.0.0.1:9")], None).expect("command");
    let reply = add_onion(&mut conn, &cmd).expect("ADD_ONION");
    assert_eq!(reply.service_id.len(), 56, "a v3 address without .onion");
    assert!(
        reply
            .service_id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b)),
        "{}",
        reply.service_id
    );
    assert!(
        reply.private_key.is_none(),
        "Flags=DiscardPK: no key in the reply"
    );

    // the same key again: tor refuses a second service with the same address (status only)
    let again = add_onion(&mut conn, &cmd).unwrap_err().to_string();
    assert!(
        again.starts_with("tor refused ADD_ONION (status 5"),
        "{again}"
    );
    assert!(!again.contains(&reply.service_id), "{again}");
}

#[test]
#[ignore = "нужен установленный Tor; запуск: cargo test -p myrtana-tor -- --ignored"]
fn real_tor_refuses_a_wrong_cookie() {
    let mut t = start_tor();
    let real = t.data_dir.join(COOKIE_FILE);
    // wait for the real cookie so that the port is really tor's
    let mut conn = connect(&mut t);
    authenticate_safecookie(&mut conn, &real, Duration::from_secs(30), &mut fill_nonce)
        .expect("SAFECOOKIE with the real cookie");

    // a cookie of the right size that is not tor's: the SERVERHASH tor sends does not match ours
    let fake = t.data_dir.join("other_cookie");
    std::fs::write(&fake, [0x55u8; 32]).expect("write");
    let mut conn = connect(&mut t);
    let e = authenticate_safecookie(&mut conn, &fake, Duration::from_secs(5), &mut fill_nonce)
        .unwrap_err();
    assert_eq!(
        e.to_string(),
        "Tor control port: SAFECOOKIE authentication failed"
    );

    // a cookie that is not 32 bytes: refused before anything is sent
    std::fs::write(&fake, [0x55u8; 31]).expect("write");
    let mut conn = connect(&mut t);
    let e = authenticate_safecookie(&mut conn, &fake, Duration::from_secs(5), &mut fill_nonce)
        .unwrap_err();
    assert_eq!(
        e.to_string(),
        "Tor control port: SAFECOOKIE authentication failed"
    );

    // and the real cookie still works on a fresh connection
    let mut conn = connect(&mut t);
    authenticate_safecookie(&mut conn, &real, Duration::from_secs(5), &mut fill_nonce)
        .expect("the real cookie after the refusals");
}
