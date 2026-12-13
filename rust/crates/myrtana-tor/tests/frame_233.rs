//! Task 233, step 6.3: the frame of `onion_transport.py` (`encode_frame`, `read_frame`,
//! `read_frame_until`, `min_len`, `type_name`, `L_MAX`, `MAX_PACKET`, `HEADER_LEN`).
//!
//! Compared with the Python reference `tests/data/proto_233/py_onion_233.json`:
//!   info-00 (L_MAX, MAX_PACKET, HEADER_LEN), minlen-00..10 (MIN_LEN of the 11 types),
//!   frame_enc-00..35 (the encoding and its errors; frame_enc-12 is a Python-only `str` argument,
//!   not expressible in Rust, see `frame_enc_python_only_record`), frame_read-00..14 (the reading
//!   of a frame from a socket: packet / none / error with the class and the text).
//! The error texts `texts::FRAME_*` are also checked word for word. Own tests: the round trip of
//! every type, the length checks done before the body is read, the deadlines of
//! `read_frame_until`, `type_name`. No Tor, no real keys.

mod support_233;

use std::io::Write;
use std::net::Shutdown;
use std::time::{Duration, Instant};

use myrtana_tor::frame::{
    HEADER_LEN, L_MAX, MAX_PACKET, encode_frame, min_len, read_frame, read_frame_until, type_name,
};
use myrtana_tor::texts;
use myrtana_tor::transport::ALLOWED_TYPES;
use myrtana_wire::{
    T_ACK_BUNDLE, T_DATA_ENVELOPE, T_ERR_EPOCH_EXCEEDED, T_ERR_EXPIRED, T_ERR_KEY_LOST,
    T_ERR_RATE_LIMITED, T_ERR_STALE_REQUEST, T_REQ_BUNDLE, T_REQ_CONTACT, T_RES_BUNDLE,
    T_RES_CONTACT, VER,
};
use support_233::{packet, record, records, req, sha256_hex, tcp_pair};

#[test]
fn constants_match_the_reference() {
    let r = record("info-00");
    assert_eq!(L_MAX, Duration::from_secs(r.num('b')));
    assert_eq!(L_MAX, Duration::from_secs(120));
    assert_eq!(MAX_PACKET as u64, r.num('c'));
    assert_eq!(MAX_PACKET, 3749);
    assert_eq!(HEADER_LEN as u64, r.num('d'));
    assert_eq!(HEADER_LEN, 4);
}

#[test]
fn frame_error_texts_word_for_word() {
    assert_eq!(
        texts::FRAME_UNKNOWN_TYPE,
        "frame: unknown packet version or type"
    );
    assert_eq!(
        texts::FRAME_SHORTER_THAN_TYPE_MIN,
        "frame: packet shorter than the minimum for the type"
    );
    assert_eq!(
        texts::FRAME_PACKET_TOO_LARGE,
        "frame: packet larger than the maximum"
    );
    assert_eq!(
        texts::FRAME_SHORTER_THAN_HEADER,
        "frame: packet shorter than the header"
    );
    assert_eq!(
        texts::FRAME_LENGTH_TOO_LARGE,
        "frame: length larger than the maximum"
    );
    assert_eq!(texts::FRAME_READ_TIMEOUT, "frame read timeout");
    assert_eq!(
        texts::FRAME_CONNECTION_LOST_MID_FRAME,
        "connection lost in the middle of a frame"
    );
}

#[test]
fn min_len_of_every_type_matches_the_reference() {
    let recs = records("minlen");
    assert_eq!(recs.len(), ALLOWED_TYPES.len());
    for r in &recs {
        let t = u8::try_from(r.num('a')).expect("type fits a byte");
        assert!(ALLOWED_TYPES.contains(&t), "{}: type {t}", r.id);
        assert_eq!(min_len(t), Some(r.num('b') as usize), "{}", r.id);
    }
    // the reference lists exactly the allowed types
    let listed: Vec<u8> = recs.iter().map(|r| r.num('a') as u8).collect();
    let mut allowed = ALLOWED_TYPES.to_vec();
    allowed.sort_unstable();
    assert_eq!(listed, allowed);
}

#[test]
fn min_len_of_another_type_is_none() {
    for t in [0x06, 0x0f, 0x15, 0x63, 0x80, 0xff] {
        assert_eq!(min_len(t), None, "type {t:#04x}");
    }
}

/// The packet of a `frame_enc` record: the head (a), the length (b), the fill byte (c).
fn enc_packet(head: &[u8], n: usize, fill: u8) -> Vec<u8> {
    if n >= 2 {
        let mut p = head.to_vec();
        p.resize(n, fill);
        p
    } else {
        head[..n].to_vec()
    }
}

#[test]
fn frame_enc_records_match_the_reference() {
    let mut checked = 0;
    let mut ok_count = 0;
    let mut err_count = 0;
    for r in records("frame_enc") {
        let Some(head) = r.bytes('a') else {
            continue; // frame_enc-12: Python str argument
        };
        let n = r.num('b') as usize;
        let fill = r.req_bytes('c')[0];
        let pkt = enc_packet(head, n, fill);
        assert_eq!(pkt.len(), n, "{}", r.id);
        let got = encode_frame(&pkt);
        match r.text('d') {
            Some(sha) => {
                let frame = got.unwrap_or_else(|e| panic!("{}: unexpected error {e}", r.id));
                assert_eq!(sha256_hex(&frame), sha, "{}", r.id);
                assert_eq!(frame.len(), HEADER_LEN + n, "{}", r.id);
                assert_eq!(frame[..4], (n as u32).to_be_bytes(), "{}", r.id);
                assert_eq!(frame[4..], pkt[..], "{}", r.id);
                ok_count += 1;
            }
            None => {
                assert_eq!(r.req_text('e'), "FrameError", "{}", r.id);
                let e = got.expect_err(&format!("{}: must be refused", r.id));
                assert!(e.is_frame_error(), "{}", r.id);
                assert_eq!(e.text(), r.req_text('f'), "{}", r.id);
                assert_eq!(e.to_string(), r.req_text('f'), "{}", r.id);
                err_count += 1;
            }
        }
        checked += 1;
    }
    assert_eq!(checked, 35);
    assert_eq!(ok_count, 15);
    assert_eq!(err_count, 20);
}

#[test]
fn frame_enc_python_only_record() {
    // frame_enc-12: `encode_frame("text")` raises "frame: packet must be bytes" in Python. The
    // Rust function takes `&[u8]`, so a non-bytes argument does not compile; the record is not
    // portable, and no Rust text exists for it.
    let r = record("frame_enc-12");
    assert_eq!(r.bytes('a'), None);
    assert_eq!(r.req_text('f'), "frame: packet must be bytes");
}

#[test]
fn encode_boundaries_by_text() {
    let ack = [VER, T_ACK_BUNDLE];
    let e = encode_frame(&packet(ack, MAX_PACKET + 1, 0)).expect_err("above MAX_PACKET");
    assert_eq!(e.text(), texts::FRAME_PACKET_TOO_LARGE);
    let f = encode_frame(&packet(ack, MAX_PACKET, 0)).expect("MAX_PACKET is allowed");
    assert_eq!(f.len(), MAX_PACKET + HEADER_LEN);
    let e = encode_frame(&[]).expect_err("empty");
    assert_eq!(e.text(), texts::FRAME_SHORTER_THAN_HEADER);
    let e = encode_frame(&[VER]).expect_err("one byte");
    assert_eq!(e.text(), texts::FRAME_SHORTER_THAN_HEADER);
    let e = encode_frame(&packet([0xff, 0xff], 10, 0)).expect_err("unknown");
    assert_eq!(e.text(), texts::FRAME_UNKNOWN_TYPE);
    // another version, an allowed type
    let e = encode_frame(&packet([VER ^ 1, T_REQ_CONTACT], 138, 0)).expect_err("version");
    assert_eq!(e.text(), texts::FRAME_UNKNOWN_TYPE);
    // the size check comes before the type check
    let e = encode_frame(&packet([0xff, 0xff], MAX_PACKET + 1, 0)).expect_err("too large");
    assert_eq!(e.text(), texts::FRAME_PACKET_TOO_LARGE);
}

#[test]
fn every_type_round_trips_at_its_minimum_and_one_less_is_refused() {
    for t in ALLOWED_TYPES {
        let min = min_len(t).expect("allowed type has a minimum");
        let pkt = packet([VER, t], min, 0x5a);
        let frame = encode_frame(&pkt).expect("minimum length is accepted");
        let (mut c, mut s) = tcp_pair();
        c.write_all(&frame).expect("write frame");
        let got = read_frame(&mut s, Some(Duration::from_secs(2)))
            .expect("read")
            .expect("one frame");
        assert_eq!(got, pkt, "type {t:#04x}");
        let e = encode_frame(&packet([VER, t], min - 1, 0x5a)).expect_err("one byte short");
        assert_eq!(
            e.text(),
            texts::FRAME_SHORTER_THAN_TYPE_MIN,
            "type {t:#04x}"
        );
        assert!(e.is_frame_error());
    }
}

/// Sends `raw` on a fresh pair; with `close` the writing side is shut down (end of data).
fn read_raw(
    raw: &[u8],
    timeout: Duration,
    close: bool,
) -> (
    Result<Option<Vec<u8>>, myrtana_tor::TransportError>,
    Duration,
) {
    let (mut c, mut s) = tcp_pair();
    if !raw.is_empty() {
        c.write_all(raw).expect("write raw bytes");
    }
    if close {
        c.shutdown(Shutdown::Write).expect("shutdown write");
    }
    let t0 = Instant::now();
    let out = read_frame(&mut s, Some(timeout));
    let elapsed = t0.elapsed();
    drop(c); // the peer is kept open until the read has finished
    (out, elapsed)
}

#[test]
fn frame_read_records_match_the_reference() {
    let mut n_packet = 0;
    let mut n_none = 0;
    let mut n_err = 0;
    for r in records("frame_read") {
        let raw = r.bytes('b').unwrap_or(&[]).to_vec();
        let timeout: f64 = r.req_text('c').parse().expect("timeout in seconds");
        // the timeout cases keep the peer open and silent
        let close = !r.req_text('a').starts_with("timeout-");
        let (out, elapsed) = read_raw(&raw, Duration::from_secs_f64(timeout), close);
        match r.req_text('d').as_str() {
            "packet" => {
                let p = out
                    .unwrap_or_else(|e| panic!("{}: error {e}", r.id))
                    .unwrap_or_else(|| panic!("{}: no packet", r.id));
                assert_eq!(sha256_hex(&p), r.req_text('e'), "{}", r.id);
                n_packet += 1;
            }
            "none" => {
                assert_eq!(out.expect("no error"), None, "{}", r.id);
                n_none += 1;
            }
            "error" => {
                let e = out.expect_err(&format!("{}: must fail", r.id));
                assert_eq!(e.text(), r.req_text('f'), "{}", r.id);
                assert_eq!(
                    e.is_frame_error(),
                    r.req_text('e') == "FrameError",
                    "{}: error class",
                    r.id
                );
                n_err += 1;
            }
            other => panic!("{}: outcome {other}", r.id),
        }
        if !close {
            // a timeout is a timeout: not before the deadline, not much after it
            assert!(
                elapsed >= Duration::from_millis(250),
                "{}: {elapsed:?}",
                r.id
            );
            assert!(elapsed < Duration::from_secs(3), "{}: {elapsed:?}", r.id);
        }
    }
    assert_eq!((n_packet, n_none, n_err), (2, 1, 12));
}

#[test]
fn a_frame_is_accepted_and_trailing_bytes_stay_for_the_next_read() {
    let first = req();
    let second = packet([VER, T_REQ_CONTACT], 140, 0x33);
    let mut wire = encode_frame(&first).expect("first");
    wire.extend_from_slice(&encode_frame(&second).expect("second"));
    let (mut c, mut s) = tcp_pair();
    c.write_all(&wire).expect("write");
    let t = Some(Duration::from_secs(2));
    assert_eq!(read_frame(&mut s, t).expect("1").expect("frame 1"), first);
    assert_eq!(read_frame(&mut s, t).expect("2").expect("frame 2"), second);
    c.shutdown(Shutdown::Write).expect("shutdown");
    assert_eq!(read_frame(&mut s, t).expect("end"), None);
}

#[test]
fn a_bad_length_is_refused_before_the_body_is_waited_for() {
    // the peer sends only the header and stays silent: the answer must be the frame error at
    // once, not "frame read timeout"
    for (len, text) in [
        (3750u32, texts::FRAME_LENGTH_TOO_LARGE),
        (u32::MAX, texts::FRAME_LENGTH_TOO_LARGE),
        (0, texts::FRAME_SHORTER_THAN_HEADER),
        (1, texts::FRAME_SHORTER_THAN_HEADER),
    ] {
        let (out, elapsed) = read_raw(&len.to_be_bytes(), Duration::from_secs(5), false);
        let e = out.expect_err("bad length");
        assert!(e.is_frame_error(), "len {len}");
        assert_eq!(e.text(), text, "len {len}");
        assert!(elapsed < Duration::from_secs(2), "len {len}: {elapsed:?}");
    }
    // MAX_PACKET itself is a legal length: the reader waits for the body
    let (out, _) = read_raw(
        &(MAX_PACKET as u32).to_be_bytes(),
        Duration::from_millis(300),
        false,
    );
    assert_eq!(
        out.expect_err("silent body").text(),
        texts::FRAME_READ_TIMEOUT
    );
}

#[test]
fn a_type_below_its_minimum_is_refused_after_two_bytes() {
    // length 50, REQ_CONTACT head, then silence: refused on the head, the body is not awaited
    let mut raw = 50u32.to_be_bytes().to_vec();
    raw.extend_from_slice(&[VER, T_REQ_CONTACT]);
    let (out, elapsed) = read_raw(&raw, Duration::from_secs(5), false);
    let e = out.expect_err("below the minimum");
    assert!(e.is_frame_error());
    assert_eq!(e.text(), texts::FRAME_SHORTER_THAN_TYPE_MIN);
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
}

#[test]
fn read_frame_until_has_two_deadlines() {
    let t = Duration::from_millis(250);
    // no data: the header deadline expires
    let (_c, mut s) = tcp_pair();
    let e = read_frame_until(&mut s, Some(Instant::now() + t), None).expect_err("header");
    assert_eq!(e.text(), texts::FRAME_READ_TIMEOUT);
    assert!(!e.is_frame_error());
    // the header arrived, the body stalls: the frame deadline (not the header one) expires
    let (mut c, mut s) = tcp_pair();
    let frame = encode_frame(&req()).expect("frame");
    c.write_all(&frame[..10]).expect("partial");
    let t0 = Instant::now();
    let e = read_frame_until(&mut s, None, Some(t0 + t)).expect_err("body");
    assert_eq!(e.text(), texts::FRAME_READ_TIMEOUT);
    assert!(t0.elapsed() >= Duration::from_millis(200));
    // a long frame deadline with a header deadline in the future still completes
    let (mut c, mut s) = tcp_pair();
    c.write_all(&frame).expect("whole");
    let far = Instant::now() + Duration::from_secs(5);
    let got = read_frame_until(&mut s, Some(far), Some(far))
        .expect("read")
        .expect("frame");
    assert_eq!(got, req());
}

#[test]
fn type_name_of_every_type() {
    let names = [
        (T_DATA_ENVELOPE, "T_DATA_ENVELOPE"),
        (T_REQ_BUNDLE, "T_REQ_BUNDLE"),
        (T_RES_BUNDLE, "T_RES_BUNDLE"),
        (T_ACK_BUNDLE, "T_ACK_BUNDLE"),
        (T_REQ_CONTACT, "T_REQ_CONTACT"),
        (T_RES_CONTACT, "T_RES_CONTACT"),
        (T_ERR_RATE_LIMITED, "T_ERR_RATE_LIMITED"),
        (T_ERR_STALE_REQUEST, "T_ERR_STALE_REQUEST"),
        (T_ERR_EPOCH_EXCEEDED, "T_ERR_EPOCH_EXCEEDED"),
        (T_ERR_KEY_LOST, "T_ERR_KEY_LOST"),
        (T_ERR_EXPIRED, "T_ERR_EXPIRED"),
    ];
    assert_eq!(names.len(), ALLOWED_TYPES.len());
    for (t, name) in names {
        assert_eq!(type_name(&[VER, t, 0, 0]), name);
    }
    assert_eq!(type_name(&[VER, 0x63]), "0x63");
    assert_eq!(type_name(&[VER, 0x06]), "0x06");
    assert_eq!(type_name(&[VER]), "?");
    assert_eq!(type_name(&[]), "?");
}
