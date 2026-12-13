//! Task 232b: `recv_exact` with a scripted stream. The expected texts are the ones of
//! `onion_transport._recv_exact` (Python), word for word.

use std::io::{self, Read};
use std::time::{Duration, Instant};

use myrtana_tor::control::{ReadStage, ReadTimeout, recv_exact};

/// Reads the given chunks one per call, then (if `tail` is an error) fails, else reports EOF.
struct Scripted {
    chunks: Vec<Vec<u8>>,
    pos: usize,
    tail: Option<io::ErrorKind>,
    set_timeout_fails: bool,
}

impl Scripted {
    fn new(chunks: &[&[u8]]) -> Self {
        Scripted {
            chunks: chunks.iter().map(|c| c.to_vec()).collect(),
            pos: 0,
            tail: None,
            set_timeout_fails: false,
        }
    }
}

impl Read for Scripted {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.chunks.len() {
            let c = &mut self.chunks[self.pos];
            let k = c.len().min(out.len());
            out[..k].copy_from_slice(&c[..k]);
            c.drain(..k);
            if c.is_empty() {
                self.pos += 1;
            }
            return Ok(k);
        }
        match self.tail {
            Some(kind) => Err(io::Error::from(kind)),
            None => Ok(0),
        }
    }
}

impl ReadTimeout for Scripted {
    fn set_read_timeout(&self, _t: Option<Duration>) -> io::Result<()> {
        if self.set_timeout_fails {
            Err(io::Error::from(io::ErrorKind::Other))
        } else {
            Ok(())
        }
    }
}

fn far() -> Option<Instant> {
    Some(Instant::now() + Duration::from_secs(60))
}

const STAGES: [ReadStage; 3] = [
    ReadStage::Frame,
    ReadStage::SocksGreeting,
    ReadStage::SocksConnect,
];

fn stage_name(s: ReadStage) -> Option<&'static str> {
    match s {
        ReadStage::Frame => None,
        ReadStage::SocksGreeting => Some("greeting reply"),
        ReadStage::SocksConnect => Some("CONNECT reply"),
    }
}

fn expected(s: ReadStage, frame: &str, socks_prefix: &str) -> String {
    match stage_name(s) {
        None => frame.to_string(),
        Some(n) => format!("{socks_prefix} {n}"),
    }
}

#[test]
fn full_read_in_pieces() {
    let mut s = Scripted::new(&[b"ab", b"c", b"def"]);
    let got = recv_exact(&mut s, 6, far(), false, ReadStage::Frame).expect("read");
    assert_eq!(got, Some(b"abcdef".to_vec()));
}

#[test]
fn full_read_without_deadline_and_zero_length() {
    let mut s = Scripted::new(&[b"xyz"]);
    assert_eq!(
        recv_exact(&mut s, 3, None, false, ReadStage::SocksConnect).expect("read"),
        Some(b"xyz".to_vec())
    );
    let mut e = Scripted::new(&[]);
    assert_eq!(
        recv_exact(&mut e, 0, far(), false, ReadStage::Frame).expect("zero"),
        Some(Vec::new())
    );
}

#[test]
fn eof_at_start_allowed_gives_none() {
    let mut s = Scripted::new(&[]);
    assert_eq!(
        recv_exact(&mut s, 4, far(), true, ReadStage::Frame).expect("eof"),
        None
    );
}

#[test]
fn eof_at_start_not_allowed_is_error_for_each_stage() {
    for st in STAGES {
        let mut s = Scripted::new(&[]);
        let e = recv_exact(&mut s, 4, far(), false, st).expect_err("eof");
        let want = expected(
            st,
            "connection lost in the middle of a frame",
            "SOCKS: Tor closed the connection before",
        );
        assert_eq!(e.text(), want);
        assert_eq!(e.to_string(), want);
    }
}

#[test]
fn eof_in_the_middle_is_error_even_with_allow_eof() {
    for st in STAGES {
        let mut s = Scripted::new(&[b"ab"]);
        let e = recv_exact(&mut s, 4, far(), true, st).expect_err("mid eof");
        let want = expected(
            st,
            "connection lost in the middle of a frame",
            "SOCKS: Tor closed the connection before",
        );
        assert_eq!(e.text(), want);
    }
}

#[test]
fn timed_out_read_gives_timeout_text_per_stage() {
    for kind in [io::ErrorKind::TimedOut, io::ErrorKind::WouldBlock] {
        for st in STAGES {
            let mut s = Scripted::new(&[b"a"]);
            s.tail = Some(kind);
            let e = recv_exact(&mut s, 4, far(), false, st).expect_err("timeout");
            assert_eq!(
                e.text(),
                expected(st, "frame read timeout", "SOCKS: timeout")
            );
        }
    }
}

#[test]
fn passed_deadline_gives_timeout_text_per_stage() {
    for st in STAGES {
        let mut s = Scripted::new(&[b"abcd"]);
        let past = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .or_else(|| Some(Instant::now()));
        let e = recv_exact(&mut s, 4, past, false, st).expect_err("deadline");
        assert_eq!(
            e.text(),
            expected(st, "frame read timeout", "SOCKS: timeout")
        );
    }
}

#[test]
fn other_io_error_gives_connection_lost_text_per_stage() {
    for st in STAGES {
        let mut s = Scripted::new(&[]);
        s.tail = Some(io::ErrorKind::ConnectionReset);
        let e = recv_exact(&mut s, 4, far(), false, st).expect_err("reset");
        assert_eq!(
            e.text(),
            expected(
                st,
                "connection lost while reading",
                "SOCKS: connection lost while reading"
            )
        );
    }
}

#[test]
fn failing_set_timeout_gives_connection_lost_text() {
    let mut s = Scripted::new(&[b"abcd"]);
    s.set_timeout_fails = true;
    let e = recv_exact(&mut s, 4, far(), false, ReadStage::Frame).expect_err("set timeout");
    assert_eq!(e.text(), "connection lost while reading");
}

#[test]
fn interrupted_read_is_retried() {
    struct Once(bool);
    impl Read for Once {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if !self.0 {
                self.0 = true;
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            out[0] = 7;
            Ok(1)
        }
    }
    impl ReadTimeout for Once {
        fn set_read_timeout(&self, _t: Option<Duration>) -> io::Result<()> {
            Ok(())
        }
    }
    let got = recv_exact(&mut Once(false), 1, None, false, ReadStage::Frame).expect("retry");
    assert_eq!(got, Some(vec![7]));
}
