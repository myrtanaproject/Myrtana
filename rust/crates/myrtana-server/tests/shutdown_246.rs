//! Task 246: the normal stop of `myrtana-server`.
//!
//! (a) [`serve_until`] ends with `Ok` when the [`StopSignal`] is requested: idle, with a client
//!     connected and waiting, and with the request made before the serving (the path of the
//!     console handler, without a real console signal).
//! (b) The Drop of `SocksTor` kills its tor process, also on the path of `main` (the owner of the
//!     tor goes out of scope after `serve_until` returned).
//!
//! No real tor.exe and no network: this test binary is also the fake tor. It has its own `main`
//! (`harness = false`): `--version` prints a version line, `-f <torrc>` listens on the
//! `SocksPort` / `ControlPort` of the torrc for at most [`FAKE_TOR_LIFETIME`] and exits. Any
//! other run is the test runner (arguments not starting with `-` are name filters).

use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use myrtana_ipc::{
    CoreClientConnection, Dispatcher, Handler, IpcError, LocalListener, Map, ROLE_CORE,
    connect_client, open_listener,
};
use myrtana_server::{StopSignal, serve_until};
use myrtana_tor::node::SocksTor;

/// The fake tor exits by itself after this time (a test that died leaves no process behind).
const FAKE_TOR_LIFETIME: Duration = Duration::from_secs(120);
/// The longest wait for `serve_until` to return after the stop request.
const STOP_LIMIT: Duration = Duration::from_secs(10);

// ------------------------------------------------------------------------------ fake tor

fn fake_tor(torrc: &str) {
    let Ok(text) = std::fs::read_to_string(torrc) else {
        std::process::exit(2);
    };
    let mut held = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(key), Some(value)) = (parts.next(), parts.next()) else {
            continue;
        };
        if key != "SocksPort" && key != "ControlPort" {
            continue;
        }
        let Ok(addr) = value.parse::<SocketAddr>() else {
            continue; // "0": no port
        };
        match TcpListener::bind(addr) {
            Ok(l) => held.push(l),
            Err(_) => std::process::exit(3),
        }
    }
    std::thread::sleep(FAKE_TOR_LIFETIME);
    drop(held);
}

// ------------------------------------------------------------------------------ helpers

fn unique_name(tag: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    format!("myrtana246-{tag}-{}-{nanos}", std::process::id())
}

fn ping_dispatcher() -> Dispatcher {
    let ping: Handler = Box::new(|_, _| Ok(Map::new()));
    Dispatcher::new(vec![("ping".to_owned(), ping)])
}

fn listener(name: &str) -> Arc<dyn LocalListener> {
    Arc::from(open_listener(name, ROLE_CORE).expect("listener"))
}

/// `serve_until` on its own thread; the result arrives on the returned receiver.
fn spawn_serve(
    name: &str,
    stop: Arc<StopSignal>,
) -> (
    mpsc::Receiver<Result<(), IpcError>>,
    std::thread::JoinHandle<()>,
) {
    let l = listener(name);
    let (tx, rx) = mpsc::channel();
    let t = std::thread::spawn(move || {
        let r = serve_until(l, &ping_dispatcher(), &stop);
        let _ = tx.send(r);
    });
    (rx, t)
}

fn connect(name: &str) -> CoreClientConnection {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match connect_client(name, ROLE_CORE) {
            Ok(c) => return CoreClientConnection::new(c),
            Err(e) if Instant::now() > deadline => panic!("client connection: {e}"),
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

fn port_open(port: u16) -> bool {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_ok()
}

/// The PID listening on `port` (only one), if the platform can tell.
fn listener_pid(port: u16) -> Option<u32> {
    let pids = myrtana_memlock::listener_pids(port)?;
    assert_eq!(pids.len(), 1, "one process listens on the SOCKS port");
    pids.into_iter().next()
}

#[cfg(windows)]
fn process_alive(pid: u32) -> bool {
    let out = std::process::Command::new("tasklist")
        .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
        .output()
        .expect("tasklist");
    String::from_utf8_lossy(&out.stdout).contains(&format!("\"{pid}\""))
}

#[cfg(not(windows))]
fn process_alive(pid: u32) -> bool {
    std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .status()
        .is_ok_and(|s| s.success())
}

fn fake_socks() -> SocksTor {
    let exe: PathBuf = std::env::current_exe().expect("test executable");
    let mut socks = SocksTor::new(false, Duration::from_secs(30), false);
    socks.set_tor_path(Some(exe));
    socks
}

/// The fake tor started through `SocksTor`: the SOCKS port and the PID of the process.
fn start_fake(socks: &mut SocksTor) -> (u16, Option<u32>) {
    let port = socks
        .start(&mut |n| n.fill(0x46))
        .expect("the fake tor starts");
    assert!(port_open(port), "the fake tor listens");
    let pid = listener_pid(port);
    if let Some(pid) = pid {
        assert!(process_alive(pid), "the fake tor process lives");
    }
    (port, pid)
}

fn assert_stopped(port: u16, pid: Option<u32>) {
    assert!(!port_open(port), "the SOCKS port is closed after the Drop");
    if let Some(pid) = pid {
        assert!(!process_alive(pid), "the fake tor process is gone");
    }
}

// ------------------------------------------------------------------------------ tests (a)

fn stop_signal_is_a_flag() {
    let s = StopSignal::new();
    assert!(!s.is_requested());
    s.request();
    s.request();
    assert!(s.is_requested());
}

fn serve_until_returns_ok_when_stopped_while_idle() {
    let name = unique_name("idle");
    let stop = Arc::new(StopSignal::new());
    let (rx, t) = spawn_serve(&name, Arc::clone(&stop));
    std::thread::sleep(Duration::from_millis(300));
    assert!(rx.try_recv().is_err(), "serve_until runs until the request");
    let at = Instant::now();
    stop.request();
    let r = rx.recv_timeout(STOP_LIMIT).expect("serve_until returned");
    assert_eq!(r, Ok(()), "serve_until result");
    assert!(at.elapsed() < STOP_LIMIT);
    t.join().expect("serve thread");
}

fn serve_until_returns_ok_with_a_waiting_client() {
    let name = unique_name("client");
    let stop = Arc::new(StopSignal::new());
    let (rx, t) = spawn_serve(&name, Arc::clone(&stop));
    let client = connect(&name);
    let reply = client
        .call("ping", Map::new())
        .expect("ping before the stop");
    assert!(reply.get("ok").is_some());
    // The client stays connected and silent: the server waits in the read of the next request.
    std::thread::sleep(Duration::from_millis(200));
    stop.request();
    let r = rx.recv_timeout(STOP_LIMIT).expect("serve_until returned");
    assert_eq!(r, Ok(()), "serve_until result");
    t.join().expect("serve thread");
    assert!(
        client.call("ping", Map::new()).is_err(),
        "the connection is closed after the stop"
    );
    client.close();
}

fn serve_until_returns_at_once_when_requested_before() {
    let name = unique_name("before");
    let stop = Arc::new(StopSignal::new());
    stop.request();
    let (rx, t) = spawn_serve(&name, Arc::clone(&stop));
    let r = rx.recv_timeout(STOP_LIMIT).expect("serve_until returned");
    assert_eq!(r, Ok(()));
    t.join().expect("serve thread");
}

// ------------------------------------------------------------------------------ tests (b)

fn socks_tor_drop_kills_the_tor_process() {
    let mut socks = fake_socks();
    let (port, pid) = start_fake(&mut socks);
    drop(socks);
    assert_stopped(port, pid);
}

/// The path of `main`: the owner of the tor lives while `serve_until` serves; the stop request
/// ends the serving with `Ok`, the owner goes out of scope and its Drop kills the process.
fn stop_request_ends_serving_and_drop_kills_tor() {
    let name = unique_name("main");
    let stop = Arc::new(StopSignal::new());
    let l = listener(&name);
    let (tx, rx) = mpsc::channel();
    let st = Arc::clone(&stop);
    let t = std::thread::spawn(move || {
        let mut socks = fake_socks();
        let started = start_fake(&mut socks);
        tx.send(started).expect("report the start");
        let r = serve_until(l, &ping_dispatcher(), &st);
        drop(socks);
        r
    });
    let (port, pid) = rx
        .recv_timeout(Duration::from_secs(60))
        .expect("fake tor started");
    let client = connect(&name);
    client.call("ping", Map::new()).expect("ping");
    stop.request();
    let r = t.join().expect("serve thread");
    assert_eq!(r, Ok(()), "serve_until result");
    assert_stopped(port, pid);
    client.close();
}

// ------------------------------------------------------------------------------ runner

type Test = (&'static str, fn());

const TESTS: &[Test] = &[
    ("stop_signal_is_a_flag", stop_signal_is_a_flag),
    (
        "serve_until_returns_ok_when_stopped_while_idle",
        serve_until_returns_ok_when_stopped_while_idle,
    ),
    (
        "serve_until_returns_ok_with_a_waiting_client",
        serve_until_returns_ok_with_a_waiting_client,
    ),
    (
        "serve_until_returns_at_once_when_requested_before",
        serve_until_returns_at_once_when_requested_before,
    ),
    (
        "socks_tor_drop_kills_the_tor_process",
        socks_tor_drop_kills_the_tor_process,
    ),
    (
        "stop_request_ends_serving_and_drop_kills_tor",
        stop_request_ends_serving_and_drop_kills_tor,
    ),
];

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [v] if v == "--version" => {
            println!("Tor version 0.4.9.16 (fake tor of the task 246 test).");
            return std::process::ExitCode::SUCCESS;
        }
        [f, torrc] if f == "-f" => {
            fake_tor(torrc);
            return std::process::ExitCode::SUCCESS;
        }
        _ => {}
    }
    if args.iter().any(|a| a == "--list") {
        for (name, _) in TESTS {
            println!("{name}: test");
        }
        return std::process::ExitCode::SUCCESS;
    }
    let filters: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
    let selected: Vec<&Test> = TESTS
        .iter()
        .filter(|(n, _)| filters.is_empty() || filters.iter().any(|f| n.contains(f.as_str())))
        .collect();
    println!("\nrunning {} tests", selected.len());
    let mut failed = Vec::new();
    for (name, f) in &selected {
        let ok = catch_unwind(AssertUnwindSafe(f)).is_ok();
        println!("test {name} ... {}", if ok { "ok" } else { "FAILED" });
        if !ok {
            failed.push(*name);
        }
    }
    let passed = selected.len() - failed.len();
    println!(
        "\ntest result: {}. {passed} passed; {} failed\n",
        if failed.is_empty() { "ok" } else { "FAILED" },
        failed.len()
    );
    if failed.is_empty() {
        std::process::ExitCode::SUCCESS
    } else {
        for name in failed {
            println!("failed: {name}");
        }
        std::process::ExitCode::FAILURE
    }
}
