//! Task 284 (SEC-03): the owner of the SOCKS port on Linux from `/proc`
//! (`myrtana_tor::proc_owner`). LINUX ONLY: on Windows the owner is checked from the TCP table
//! (`windows_233.rs`). No tor is started: the "tor" port is a `TcpListener` of this test process,
//! the "foreign" process is a `sleep` child; the undetermined cases use a synthetic proc tree.
#![cfg(target_os = "linux")]

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use myrtana_tor::proc_owner::{
    PROC_ROOT, PortOwner, check_port_owner_in, listening_inodes, port_owner, port_owner_in,
};
use myrtana_tor::texts;

fn me() -> u32 {
    std::process::id()
}

fn sleeper() -> Child {
    Command::new("sleep")
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sleep")
}

fn reap(mut c: Child) {
    let _ = c.kill();
    let _ = c.wait();
}

// ------------------------------------------------------------------------------ (a) ours

#[test]
fn port_held_by_our_process_is_accepted() {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = l.local_addr().expect("addr").port();
    assert_eq!(port_owner(port, me()), PortOwner::Ours);
    assert_eq!(
        check_port_owner_in(Path::new(PROC_ROOT), port, me()),
        Ok(())
    );
}

#[test]
fn wildcard_listeners_of_our_process_are_accepted() {
    let l = TcpListener::bind("0.0.0.0:0").expect("bind v4");
    let port = l.local_addr().expect("addr").port();
    assert_eq!(port_owner(port, me()), PortOwner::Ours);
    if let Ok(l6) = TcpListener::bind("[::]:0") {
        let p6 = l6.local_addr().expect("addr").port();
        assert_eq!(port_owner(p6, me()), PortOwner::Ours);
    }
}

#[test]
fn port_held_by_a_descendant_is_accepted() {
    // the "tor" is our parent-of-record: the listener belongs to this process, and the expected
    // pid is the parent of this process, of which we are a descendant
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = l.local_addr().expect("addr").port();
    let stat = std::fs::read_to_string("/proc/self/stat").expect("stat");
    let ppid: u32 = stat
        .rsplit_once(')')
        .and_then(|(_, r)| r.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .expect("ppid");
    assert_eq!(port_owner(port, ppid), PortOwner::Ours);
}

// ------------------------------------------------------------------------------ (b) foreign

#[test]
fn port_held_by_another_process_is_refused() {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = l.local_addr().expect("addr").port();
    // the expected "tor" is a child that does not listen; the port is held by this process
    let child = sleeper();
    let pid = child.id();
    let verdict = port_owner(port, pid);
    let check = check_port_owner_in(Path::new(PROC_ROOT), port, pid);
    reap(child);
    assert_eq!(verdict, PortOwner::Foreign);
    let e = check.expect_err("foreign");
    assert_eq!(e.text(), texts::TOR_PORT_FOREIGN);
    assert_eq!(e.text(), "the tor port is held by another process");
    assert!(!e.text().contains(&port.to_string()), "no port in the text");
}

// ------------------------------------------------------------------------------ (c) unknown

#[test]
fn port_without_listener_is_refused() {
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("addr").port()
    };
    assert_eq!(port_owner(port, me()), PortOwner::Unknown);
    let e = check_port_owner_in(Path::new(PROC_ROOT), port, me()).expect_err("unknown");
    assert_eq!(e.text(), texts::TOR_PORT_OWNER_UNKNOWN);
    assert_eq!(
        e.text(),
        "the owner of the tor port could not be determined"
    );
}

#[test]
fn socks_texts() {
    assert_eq!(
        texts::SOCKS_PORT_OWNER_UNKNOWN,
        "the owner of the SOCKS port could not be determined"
    );
    assert_eq!(
        texts::SOCKS_PORT_FOREIGN,
        "the SOCKS port is held by another process"
    );
}

/// A synthetic proc tree in the temporary folder, removed on drop.
struct FakeProc(PathBuf);

impl FakeProc {
    fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("myrt284_{}_{n}", me()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("net")).expect("mkdir");
        FakeProc(root)
    }
    fn root(&self) -> &Path {
        &self.0
    }
    fn tcp(&self, rows: &[(&str, u16, &str, u64)]) {
        let mut t = String::from(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  \
             timeout inode\n",
        );
        for (i, (addr, port, st, inode)) in rows.iter().enumerate() {
            t.push_str(&format!(
                "  {i}: {addr}:{port:04X} 00000000:0000 {st} 00000000:00000000 00:00000000 \
                 00000000  1000        0 {inode} 1 0000000000000000 100 0 0 10 0\n"
            ));
        }
        std::fs::write(self.0.join("net").join("tcp"), t).expect("tcp");
    }
    fn tcp_raw(&self, text: &str) {
        std::fs::write(self.0.join("net").join("tcp"), text).expect("tcp");
    }
    fn process(&self, pid: u32, ppid: u32, sockets: &[u64]) {
        let dir = self.0.join(pid.to_string());
        std::fs::create_dir_all(dir.join("fd")).expect("mkdir fd");
        std::fs::write(
            dir.join("stat"),
            format!("{pid} (t) S {ppid} {pid} {pid} 0 -1\n"),
        )
        .expect("stat");
        for (i, s) in sockets.iter().enumerate() {
            std::os::unix::fs::symlink(format!("socket:[{s}]"), dir.join("fd").join(i.to_string()))
                .expect("link");
        }
    }
}

impl Drop for FakeProc {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const LO: &str = "0100007F";

#[test]
fn synthetic_ours_descendant_and_foreign() {
    let p = FakeProc::new();
    p.tcp(&[
        (LO, 9050, "0A", 111),
        (LO, 9051, "0A", 222),
        (LO, 9052, "0A", 333),
    ]);
    p.process(10, 1, &[111]);
    p.process(11, 10, &[222]); // a child of 10
    p.process(20, 1, &[333]); // a stranger
    assert_eq!(port_owner_in(p.root(), 9050, 10), PortOwner::Ours);
    assert_eq!(port_owner_in(p.root(), 9051, 10), PortOwner::Ours);
    assert_eq!(port_owner_in(p.root(), 9052, 10), PortOwner::Foreign);
    // a child does not own its parent's port
    assert_eq!(port_owner_in(p.root(), 9050, 11), PortOwner::Foreign);
}

#[test]
fn synthetic_shared_port_is_refused() {
    // two listeners on the port (127.0.0.1 and 0.0.0.0): one of them foreign
    let p = FakeProc::new();
    p.tcp(&[(LO, 9050, "0A", 111), ("00000000", 9050, "0A", 444)]);
    p.process(10, 1, &[111]);
    p.process(20, 1, &[444]);
    assert_eq!(port_owner_in(p.root(), 9050, 10), PortOwner::Foreign);
}

#[test]
fn synthetic_undetermined_cases_are_refused() {
    // no table
    let p = FakeProc::new();
    p.process(10, 1, &[111]);
    assert_eq!(port_owner_in(p.root(), 9050, 10), PortOwner::Unknown);
    let e = check_port_owner_in(p.root(), 9050, 10).expect_err("unknown");
    assert_eq!(e.text(), texts::TOR_PORT_OWNER_UNKNOWN);

    // the listener belongs to no readable process (another user's process)
    let p = FakeProc::new();
    p.tcp(&[(LO, 9050, "0A", 555)]);
    p.process(10, 1, &[111]);
    assert_eq!(port_owner_in(p.root(), 9050, 10), PortOwner::Unknown);

    // the fd folder of the tor process cannot be read (here: absent)
    let p = FakeProc::new();
    p.tcp(&[(LO, 9050, "0A", 111)]);
    assert_eq!(port_owner_in(p.root(), 9050, 10), PortOwner::Unknown);

    // only a non-listening row on the port
    let p = FakeProc::new();
    p.tcp(&[(LO, 9050, "01", 111)]);
    p.process(10, 1, &[111]);
    assert_eq!(port_owner_in(p.root(), 9050, 10), PortOwner::Unknown);

    // a malformed row
    let p = FakeProc::new();
    p.tcp_raw("header\n  0: 0100007F:2382 00000000:0000 0A\n");
    p.process(10, 1, &[111]);
    assert_eq!(port_owner_in(p.root(), 9050, 10), PortOwner::Unknown);

    // a listening row with inode 0
    let p = FakeProc::new();
    p.tcp(&[(LO, 9050, "0A", 0)]);
    p.process(10, 1, &[111]);
    assert_eq!(port_owner_in(p.root(), 9050, 10), PortOwner::Unknown);

    // a missing proc root
    let gone = std::env::temp_dir().join(format!("myrt284_{}_absent", me()));
    assert_eq!(port_owner_in(&gone, 9050, 10), PortOwner::Unknown);
}

#[test]
fn listeners_on_other_addresses_are_ignored() {
    // 127.0.0.2 is not reached by a connection to 127.0.0.1
    let p = FakeProc::new();
    p.tcp(&[(LO, 9050, "0A", 111), ("0200007F", 9050, "0A", 666)]);
    p.process(10, 1, &[111]);
    p.process(20, 1, &[666]);
    assert_eq!(port_owner_in(p.root(), 9050, 10), PortOwner::Ours);
}

#[test]
fn table_parser() {
    let t = "header\n  0: 0100007F:2382 00000000:0000 0A 0:0 0:0 0 1000 0 77 1\n\
             \n  1: 0100007F:2382 0100007F:9999 01 0:0 0:0 0 1000 0 78 1\n";
    let got = listening_inodes(t, 0x2382, &[LO]).expect("parsed");
    assert_eq!(got.into_iter().collect::<Vec<_>>(), vec![77]);
    assert_eq!(
        listening_inodes("header\n", 1, &[LO]),
        Some(Default::default())
    );
    assert_eq!(listening_inodes("header\n 0: zz\n", 1, &[LO]), None);
}
