//! Task 247: tor.exe ends together with its parent, also when the parent dies abnormally
//! (`myrtana_memlock::KillOnCloseJob`, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`).
//!
//! (a) The job itself: a long-lived process put into a job dies when the job is dropped (its
//!     handle closed), and so does a process it started after the assignment; a failure of the
//!     OS is an `Err`, not a panic.
//! (b) An abnormal parent: a parent process (this binary in the role `--parent247`) starts the
//!     fake tor through `SocksTor` (which puts it into the job), reports the PID of the fake tor
//!     and then dies without running any destructor: `std::process::abort()`, or killed from
//!     outside (`TerminateProcess`, as `Stop-Process -Force`). The fake tor must be gone shortly
//!     after.
//!
//! No real tor.exe and no network: this test binary is also the fake tor and the helpers, so it
//! has its own `main` (`harness = false`), as `myrtana-server/tests/shutdown_246.rs`:
//!   - `--version`: a tor version line;
//!   - `-f <torrc>`: the fake tor (listens on the `SocksPort` / `ControlPort` of the torrc for at
//!     most [`HELPER_LIFETIME`]);
//!   - `--sleep247`: sleeps [`HELPER_LIFETIME`];
//!   - `--tree247`: starts a `--sleep247` child, prints `PID <pid>` of it, sleeps;
//!   - `--parent247 abort|wait`: the parent of (b);
//!   - anything else: the test runner (arguments not starting with `-` are name filters).
//!
//! Every helper exits by itself after [`HELPER_LIFETIME`], so a failed test leaves nothing behind.

// Off Windows only the `Unsupported` check runs; the process helpers stay unused there.
#![cfg_attr(not(windows), allow(dead_code, unused_imports))]

use std::io::{BufRead, BufReader, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(windows)]
use myrtana_memlock::JobStep;
use myrtana_memlock::{JobError, KillOnCloseJob};
#[cfg(windows)]
use myrtana_tor::node::SocksTor;

/// A helper process exits by itself after this time.
const HELPER_LIFETIME: Duration = Duration::from_secs(120);
/// The longest wait for a process of a closed job to disappear. The kill itself is immediate; an
/// aborted parent may first be held by Windows Error Reporting, hence the margin.
const DEATH_LIMIT: Duration = Duration::from_secs(20);

// ------------------------------------------------------------------------------ roles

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
    std::thread::sleep(HELPER_LIFETIME);
    drop(held);
}

fn self_exe() -> std::path::PathBuf {
    std::env::current_exe().expect("test executable")
}

fn spawn_role(args: &[&str]) -> Child {
    Command::new(self_exe())
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("helper process")
}

/// `--tree247`: waits for a line on stdin (the test has put this process into the job), starts
/// a child sleeper, prints its PID, then sleeps.
fn tree_role() {
    let mut go = String::new();
    if std::io::stdin().read_line(&mut go).is_err() {
        std::process::exit(4);
    }
    let child = Command::new(self_exe())
        .arg("--sleep247")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    let Ok(child) = child else {
        std::process::exit(4);
    };
    println!("PID {}", child.id());
    let _ = std::io::stdout().flush();
    std::thread::sleep(HELPER_LIFETIME);
}

/// `--parent247 abort|wait`: starts the fake tor through `SocksTor`, prints `PID <pid>` of it
/// and dies without destructors (`abort`) or waits to be killed from outside (`wait`).
#[cfg(windows)]
fn parent_role(mode: &str) {
    let mut socks = SocksTor::new(false, Duration::from_secs(30), false);
    socks.set_tor_path(Some(self_exe()));
    let Ok(port) = socks.start(&mut |n| n.fill(0x47)) else {
        std::process::exit(5);
    };
    let pid = myrtana_memlock::listener_pids(port)
        .and_then(|p| p.into_iter().next())
        .unwrap_or(0);
    println!("PID {pid}");
    let _ = std::io::stdout().flush();
    if mode == "abort" {
        // Give the test time to check that the fake tor is alive before the parent dies: the
        // check runs within milliseconds of reading the PID, so two seconds is ample.
        std::thread::sleep(Duration::from_secs(2));
        // the Drop of `socks` never runs: only the OS closing the job handle can end the fake tor
        std::process::abort();
    }
    std::thread::sleep(HELPER_LIFETIME);
    std::mem::forget(socks);
}

#[cfg(not(windows))]
fn parent_role(_mode: &str) {
    std::process::exit(6);
}

// ------------------------------------------------------------------------------ helpers

/// The `PID <pid>` line a helper prints.
fn read_pid(child: &mut Child) -> u32 {
    let out = child.stdout.take().expect("piped stdout");
    let mut line = String::new();
    BufReader::new(out)
        .read_line(&mut line)
        .expect("the helper reports a PID");
    let pid = line
        .trim()
        .strip_prefix("PID ")
        .and_then(|p| p.parse::<u32>().ok())
        .expect("a `PID <n>` line");
    assert_ne!(pid, 0, "the helper found the PID");
    pid
}

#[cfg(windows)]
fn process_alive(pid: u32) -> bool {
    let out = Command::new("tasklist")
        .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
        .output()
        .expect("tasklist");
    String::from_utf8_lossy(&out.stdout).contains(&format!("\"{pid}\""))
}

#[cfg(not(windows))]
fn process_alive(pid: u32) -> bool {
    Command::new("kill")
        .args(["-0", &pid.to_string()])
        .status()
        .is_ok_and(|s| s.success())
}

/// Waits until `pid` is gone; the time it took.
fn wait_gone(pid: u32) -> Duration {
    let at = Instant::now();
    while process_alive(pid) {
        assert!(
            at.elapsed() < DEATH_LIMIT,
            "the process is still alive after {DEATH_LIMIT:?}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    at.elapsed()
}

/// Waits until the child has exited (it is reaped here).
fn wait_exit(child: &mut Child) -> Duration {
    let at = Instant::now();
    loop {
        if child.try_wait().expect("try_wait").is_some() {
            return at.elapsed();
        }
        assert!(
            at.elapsed() < DEATH_LIMIT,
            "the process is still alive after {DEATH_LIMIT:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn port_open(port: u16) -> bool {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_ok()
}

// ------------------------------------------------------------------------------ tests (a)

#[cfg(windows)]
fn job_drop_kills_the_assigned_process() {
    let mut child = spawn_role(&["--sleep247"]);
    let job = KillOnCloseJob::for_child(&child).expect("the process is put into the job");
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        child.try_wait().expect("try_wait").is_none(),
        "the process lives while the job is held"
    );
    drop(job);
    let took = wait_exit(&mut child);
    println!("  the process ended {took:?} after the job was dropped");
}

#[cfg(windows)]
fn job_drop_kills_a_process_started_inside_the_job() {
    let mut parent = Command::new(self_exe())
        .arg("--tree247")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("helper process");
    let job = KillOnCloseJob::for_child(&parent).expect("the process is put into the job");
    // the grandchild is started only after the assignment (the line on stdin)
    let mut stdin = parent.stdin.take().expect("piped stdin");
    writeln!(stdin, "go").expect("start the grandchild");
    drop(stdin);
    let grandchild = read_pid(&mut parent);
    assert!(process_alive(grandchild), "the grandchild lives");
    drop(job);
    wait_exit(&mut parent);
    let took = wait_gone(grandchild);
    println!("  the grandchild ended {took:?} after the job was dropped");
}

#[cfg(windows)]
fn job_new_and_assign_return_results() {
    let job = KillOnCloseJob::new().expect("a job is created");
    assert!(format!("{job:?}").starts_with("KillOnCloseJob"));
    // an exited process cannot be put into a job: an `Err` of the assignment, no panic
    let mut done = Command::new("cmd")
        .args(["/c", "exit", "0"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("cmd");
    done.wait().expect("cmd exits");
    match job.assign(&done) {
        Err(JobError::Os {
            step: JobStep::Assign,
            code,
        }) => {
            assert_ne!(code, 0);
            let text = JobError::Os {
                step: JobStep::Assign,
                code,
            }
            .to_string();
            assert!(text.contains("assigning"), "error text: {text}");
        }
        other => panic!("unexpected result: {other:?}"),
    }
}

#[cfg(not(windows))]
fn job_is_unsupported_off_windows() {
    assert_eq!(KillOnCloseJob::new().err(), Some(JobError::Unsupported));
}

// ------------------------------------------------------------------------------ tests (b)

/// The parent in `mode`, the PID of its fake tor; `kill` ends the parent from outside.
#[cfg(windows)]
fn abnormal_parent(mode: &str, kill: bool) {
    let mut parent = spawn_role(&["--parent247", mode]);
    let tor = read_pid(&mut parent);
    assert!(
        process_alive(tor),
        "the fake tor lives while its parent lives"
    );
    if kill {
        parent.kill().expect("TerminateProcess of the parent");
    }
    let parent_took = wait_exit(&mut parent);
    let tor_took = wait_gone(tor);
    println!("  parent gone after {parent_took:?}, fake tor gone {tor_took:?} later");
}

#[cfg(windows)]
fn fake_tor_dies_when_the_parent_aborts() {
    abnormal_parent("abort", false);
}

#[cfg(windows)]
fn fake_tor_dies_when_the_parent_is_terminated() {
    abnormal_parent("wait", true);
}

/// The normal stop is unchanged: `stop()` kills the fake tor and closes its port, a second
/// `start()` works (a new job for the new process).
#[cfg(windows)]
fn socks_tor_stop_and_restart_with_the_job() {
    let mut socks = SocksTor::new(false, Duration::from_secs(30), false);
    socks.set_tor_path(Some(self_exe()));
    for _ in 0..2 {
        let port = socks.start(&mut |n| n.fill(0x47)).expect("fake tor starts");
        assert!(port_open(port), "the fake tor listens");
        let pid = myrtana_memlock::listener_pids(port)
            .and_then(|p| p.into_iter().next())
            .expect("the PID of the fake tor");
        socks.stop();
        assert!(!port_open(port), "the port is closed after stop()");
        wait_gone(pid);
    }
}

// ------------------------------------------------------------------------------ runner

type Test = (&'static str, fn());

#[cfg(windows)]
const TESTS: &[Test] = &[
    (
        "job_drop_kills_the_assigned_process",
        job_drop_kills_the_assigned_process,
    ),
    (
        "job_drop_kills_a_process_started_inside_the_job",
        job_drop_kills_a_process_started_inside_the_job,
    ),
    (
        "job_new_and_assign_return_results",
        job_new_and_assign_return_results,
    ),
    (
        "fake_tor_dies_when_the_parent_aborts",
        fake_tor_dies_when_the_parent_aborts,
    ),
    (
        "fake_tor_dies_when_the_parent_is_terminated",
        fake_tor_dies_when_the_parent_is_terminated,
    ),
    (
        "socks_tor_stop_and_restart_with_the_job",
        socks_tor_stop_and_restart_with_the_job,
    ),
];

#[cfg(not(windows))]
const TESTS: &[Test] = &[(
    "job_is_unsupported_off_windows",
    job_is_unsupported_off_windows,
)];

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [v] if v == "--version" => {
            println!("Tor version 0.4.9.16 (fake tor of the task 247 test).");
            return std::process::ExitCode::SUCCESS;
        }
        [f, torrc] if f == "-f" => {
            fake_tor(torrc);
            return std::process::ExitCode::SUCCESS;
        }
        [s] if s == "--sleep247" => {
            std::thread::sleep(HELPER_LIFETIME);
            return std::process::ExitCode::SUCCESS;
        }
        [t] if t == "--tree247" => {
            tree_role();
            return std::process::ExitCode::SUCCESS;
        }
        [p, mode] if p == "--parent247" => {
            parent_role(mode);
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
