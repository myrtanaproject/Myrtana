//! Task 240: the LIVE Rust <-> Rust exchange through onion services over the REAL `tor.exe`.
//! Two nodes (A and B) of the core, each over its own store, each with its own two tor
//! processes (`CoreState::with_stores_and_default_tor`), import each other's card, then A sends
//! a text and B must decrypt it (the `decrypted` counter of B for A, `CoreState::delivery`).
//!
//! The test is `#[ignore]`: it needs the tor executable, the network and several minutes. Run:
//!   MYRTANA_TOR_PATH=... cargo test -p myrtana-core --test live_240 -- --ignored --test-threads=1
//! Without `MYRTANA_TOR_PATH` (or with a path that is not a file) it FAILS with a clear text; it
//! is never skipped silently. The seeds are random for each run, the store access is
//! `FastStores` (no Argon2id); no personal data, nothing is written outside the temporary
//! folders.
//!
//! Not covered: the text of the received message is not read (the core has no command that
//! returns the received text at this step; only the `decrypted` counter of the contact is
//! observable); the ACK path is only printed (`delivered`), not required.
mod support_238;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use myrtana_core::commands::{CoreState, dispatcher};
use myrtana_core::node::StoreAccess;
use myrtana_crypto::Key32;
use myrtana_ipc::{Dispatcher, Json, Map};
use support_238::{FastStores, TempDir, code_of, s, sha256, test_rng, window};

const TOR_PATH_ENV: &str = "MYRTANA_TOR_PATH";
const PASSWORD: &str = "password-synthetic-live-240";
/// The whole exchange must finish within this time.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(600);

/// The tor executable of the environment; a failure of the test (never a skip).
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

/// A random 32-byte seed of this run: synthetic, never written to the repository.
fn random_seed(tag: &str) -> [u8; 32] {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the clock is after 1970")
        .as_nanos();
    sha256(format!("live-240-{tag}-{}-{nanos}", std::process::id()).as_bytes())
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

fn field(reply: &str, key: &str) -> String {
    let Some(Json::Obj(m)) = Json::parse(reply) else {
        panic!("the reply is not an object (code {})", code_of(reply));
    };
    m.get(key)
        .and_then(Json::as_str)
        .unwrap_or_else(|| panic!("no text field {key} in the reply (code {})", code_of(reply)))
        .to_owned()
}

/// One node: its folder, its state over the real tor, its dispatcher.
struct Live {
    state: Arc<CoreState>,
    disp: Dispatcher,
    _dir: TempDir,
}

impl Live {
    fn new(tag: &str, rng: u64) -> Self {
        let dir = TempDir::new();
        let path = dir.0.join("live.db");
        FastStores
            .create(
                &path,
                PASSWORD,
                &Key32::from_array(random_seed(&format!("{tag}-ik"))),
                &Key32::from_array(random_seed(&format!("{tag}-onion"))),
                &[3u8; 16],
                &[4u8; myrtana_crypto::aead::NONCE_LEN],
            )
            .expect("create the store with random node seeds");
        let state = Arc::new(CoreState::with_stores_and_default_tor(
            Arc::new(FastStores),
            test_rng(rng),
        ));
        state.set_store_path(Some(path));
        state.journal().set_sink(None);
        let disp = dispatcher(Arc::clone(&state));
        Live {
            state,
            disp,
            _dir: dir,
        }
    }

    fn cmd(&self, cmd: &str, args: &[(&str, Json)]) -> String {
        call(&self.disp, cmd, args)
    }

    /// Imports the card of the other node under `name`; the IK of the contact (32 bytes).
    fn import(&self, card: &str, name: &str) -> [u8; 32] {
        let rep = self.cmd("card_import_prepare", &[("card", s(card))]);
        let token = field(&rep, "token");
        let rep = self.cmd(
            "card_import_confirm",
            &[("token", s(&token)), ("display_name", s(name))],
        );
        assert_eq!(code_of(&rep), "ok", "card_import_confirm");
        let rep = self.cmd("contacts_list", &[]);
        let Some(Json::Obj(m)) = Json::parse(&rep) else {
            panic!("contacts_list is not an object");
        };
        let Some(Json::Arr(list)) = m.get("contacts") else {
            panic!("no contacts array");
        };
        assert_eq!(list.len(), 1, "exactly one contact");
        let Json::Obj(c) = &list[0] else {
            panic!("a contact is not an object");
        };
        let ik_hex = c.get("ik").and_then(Json::as_str).expect("ik of contact");
        let mut ik = [0u8; 32];
        for (i, b) in ik.iter_mut().enumerate() {
            *b = u8::from_str_radix(&ik_hex[2 * i..2 * i + 2], 16).expect("hex ik");
        }
        ik
    }
}

#[test]
#[ignore = "needs the real tor.exe and the network, minutes; run: MYRTANA_TOR_PATH=... cargo test -p myrtana-core --test live_240 -- --ignored --test-threads=1"]
fn two_nodes_exchange_a_message_through_onion() {
    let exe = tor_exe();
    let a = Live::new("a", 2401);
    let b = Live::new("b", 2402);

    for (name, n) in [("A", &a), ("B", &b)] {
        let rep = n.cmd("open_node", &[("password", s(PASSWORD))]);
        assert_eq!(
            code_of(&rep),
            "ok",
            "open_node of {name} (exe {})",
            exe.display()
        );
        assert!(n.state.node_open(), "{name} is open");
    }

    let card_a = field(&a.cmd("own_card", &[]), "card");
    let card_b = field(&b.cmd("own_card", &[]), "card");
    assert_ne!(card_a, card_b, "two different nodes");
    let ik_b_in_a = a.import(&card_b, "B");
    let ik_a_in_b = b.import(&card_a, "A");

    let text = "live-240 hello through onion";
    let t = Instant::now();
    let out = a.state.send(&ik_b_in_a, text).expect("send from A to B");
    println!("send status {} after {:?}", out.status, t.elapsed());

    // the keys of B may have to be requested first (the message is queued): tick until B decrypts
    let deadline = Instant::now() + EXCHANGE_TIMEOUT;
    let mut decrypted = 0;
    while Instant::now() < deadline {
        a.state.queue_tick();
        let _ = a.state.wait_outgoing_idle(Duration::from_secs(60));
        decrypted = b
            .state
            .delivery(&ik_a_in_b)
            .expect("delivery of B")
            .decrypted;
        if decrypted > 0 {
            break;
        }
        std::thread::sleep(Duration::from_secs(5));
    }
    let da = a.state.delivery(&ik_b_in_a).expect("delivery of A");
    println!("A: {da:?}; B decrypted {decrypted}");
    assert!(
        decrypted >= 1,
        "B decrypted the message of A within {EXCHANGE_TIMEOUT:?}"
    );

    for n in [&a, &b] {
        assert_eq!(code_of(&n.cmd("close_node", &[])), "ok");
        assert!(!n.state.node_open());
    }
}

/// Not live: without `MYRTANA_TOR_PATH` the helper panics naming the variable (the live test
/// above fails, it is not skipped).
#[test]
fn tor_exe_helper_names_the_variable_when_it_is_missing() {
    if std::env::var(TOR_PATH_ENV).is_ok() {
        return;
    }
    let p = std::panic::catch_unwind(tor_exe).expect_err("an unset variable must fail");
    let msg = p
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| p.downcast_ref::<&str>().map(|s| (*s).to_owned()))
        .expect("a text panic");
    assert!(
        msg.contains(TOR_PATH_ENV) && msg.contains("NOT skipped"),
        "{msg}"
    );
}
