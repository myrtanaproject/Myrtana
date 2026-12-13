//! Task 232, stage 6.1: `parse_version`, `version_ok`, `require_min_version` against the Python
//! reference (`tor_control.parse_version` / `version_ok`, minimum 0.4.9.16) and the fixed texts of
//! `tor_control.py` (every `TorError("...")` literal, extracted by `ast` in `gen_tor_232.py`).

mod support_232;

use myrtana_tor::texts;
use myrtana_tor::version::{MIN_TOR_VERSION, parse_version, require_min_version, version_ok};
use support_232::{parse_tuple, records};

#[test]
fn parse_version_matches_python_reference() {
    let recs = records("vparse");
    assert_eq!(recs.len(), 23);
    let (mut ok, mut err) = (0, 0);
    for r in &recs {
        let input = r.req_text('a');
        match parse_version(&input) {
            Ok(v) => {
                ok += 1;
                assert_eq!(r.text('c'), None, "{}", r.id);
                assert_eq!(Some(v), r.text('b').map(|s| parse_tuple(&s)), "{}", r.id);
                assert_eq!(version_ok(&v), r.req_text('d') == "1", "{}", r.id);
            }
            Err(e) => {
                err += 1;
                assert_eq!(r.text('b'), None, "{}", r.id);
                assert_eq!(Some(e.to_string()), r.text('c'), "{}", r.id);
                assert_eq!(e.to_string(), "Tor version not recognized");
            }
        }
    }
    assert_eq!((ok, err), (14, 9));
}

#[test]
fn version_ok_matches_python_reference() {
    let recs = records("vok");
    assert_eq!(recs.len(), 11);
    for r in &recs {
        let v = parse_tuple(&r.req_text('a'));
        assert_eq!(version_ok(&v), r.req_text('b') == "1", "{}", r.id);
        // the tuple comparison is lexicographic, as Python's
        assert_eq!(version_ok(&v), v >= [0, 4, 9, 16], "{}", r.id);
    }
}

#[test]
fn minimum_is_0_4_9_16_with_the_python_text() {
    assert_eq!(MIN_TOR_VERSION, [0, 4, 9, 16]);
    assert!(version_ok(&[0, 4, 9, 16]));
    assert!(!version_ok(&[0, 4, 9, 15]));
    assert!(require_min_version(&[0, 4, 9, 16]).is_ok());
    assert!(require_min_version(&[0, 4, 10, 0]).is_ok());
    for v in [[0, 4, 9, 15], [0, 4, 8, 99], [0, 3, 99, 99], [0, 0, 0, 0]] {
        let e = require_min_version(&v).unwrap_err();
        assert_eq!(e.to_string(), "Tor version is below the minimum 0.4.9.16");
        assert_eq!(e.text(), texts::VERSION_BELOW_MINIMUM);
    }
}

/// The text of `TorNode.start` comes from the Python source: the reference holds it.
#[test]
fn fixed_texts_are_in_the_python_source() {
    let python: Vec<String> = records("text").iter().map(|r| r.req_text('a')).collect();
    assert_eq!(python.len(), 23);
    let ours = [
        texts::VERSION_NOT_RECOGNIZED,
        texts::VERSION_BELOW_MINIMUM,
        texts::TOR_PATH_MISSING_FILE,
        texts::TOR_NOT_FOUND,
        texts::COOKIE_DID_NOT_APPEAR,
        texts::SAFECOOKIE_FAILED,
        texts::CONTROL_PORT_NO_RESPONSE,
        texts::ADD_ONION_FAILED,
        texts::ADD_ONION_REPLY_INVALID,
        texts::ADD_ONION_NO_SERVICE_ID,
        texts::ADD_ONION_PORTS_EMPTY,
        texts::ADD_ONION_BAD_VIRTUAL_PORT,
        texts::ADD_ONION_BAD_TARGET,
        texts::ADD_ONION_BAD_KEY,
        texts::POW_BURST_BELOW_RATE,
    ];
    for t in ours {
        assert!(python.iter().any(|p| p == t), "not in tor_control.py: {t}");
    }
}

/// Where Rust differs from Python on input that tor never prints (documented in `version.rs`):
/// a component above u64 saturates (the comparison with the minimum is the same), and `\d` is
/// ASCII only (Python also accepts other Unicode decimal digits). Pinned here so a change shows.
#[test]
fn documented_differences_from_python_are_pinned() {
    let big = parse_version("Tor version 0.4.9.100000000000000000000").unwrap();
    assert_eq!(big, [0, 4, 9, u64::MAX]);
    assert!(version_ok(&big)); // Python: (0, 4, 9, 10**20) >= minimum, the same answer
    // Python: (0, 4, 9, 16); Rust: not recognized (U+0660 is ARABIC-INDIC DIGIT ZERO)
    let e = parse_version("Tor version \u{660}.4.9.16").unwrap_err();
    assert_eq!(e.to_string(), "Tor version not recognized");
}

#[test]
fn parse_version_first_match_and_search_semantics() {
    // re.search: the first position where the whole pattern matches
    assert_eq!(
        parse_version("Tor version 1.2.3 Tor version 4.5.6.7 Tor version 8.8.8.8").unwrap(),
        [4, 5, 6, 7]
    );
    // the digit runs are greedy and a fifth component is left alone
    assert_eq!(
        parse_version("Tor version 1.2.3.4.5").unwrap(),
        [1, 2, 3, 4]
    );
    // an unrelated line before the banner
    assert_eq!(
        parse_version("Warning: x\nTor version 0.4.9.16 (git-1).\n").unwrap(),
        [0, 4, 9, 16]
    );
}
