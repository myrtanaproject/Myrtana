//! Task 232, stage 6.2: Tor bridges (`tor_bridges.py`): `parse_bridges`, `scrub_log`,
//! `bridge_config_with`, `torrc_dir`, against the Python reference (`py_ref_232.json`, kinds
//! `bridges`, `scrub`, `bcfg`, `torrcdir`) and the cases of `test_b2_bridges.py`.
//!
//! The `bcfg` / `torrcdir` vectors use Windows path templates, so they are compiled on Windows
//! only (`#[cfg(windows)]`). Their obfs4 paths have no space and only ASCII: the Windows 8.3 short
//! name of `_win_short_path` (`GetShortPathNameW`) is not ported (no unsafe code), and the
//! fallback of the port is tested separately (`path_with_a_space_takes_the_fallback`).
//! All bridge values are fictional (documentation addresses).

mod support_232;

use myrtana_tor::bridges::{
    BridgeConfig, ENV_BRIDGES, ENV_OBFS4_PATH, bridge_config_with, bridges_requested_with,
    parse_bridges, scrub_log,
};
use support_232::{Tree, env_of, records};

const FP: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const FAKE1: &str = "obfs4 192.0.2.1:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA iat-mode=0";
const FAKE2: &str = "obfs4 198.51.100.7:9001 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB cert=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB iat-mode=1";

#[test]
fn parse_bridges_matches_python_reference() {
    let recs = records("bridges");
    assert_eq!(recs.len(), 29);
    let (mut ok, mut errors) = (0, 0);
    for r in &recs {
        let raw = r.req_text('a');
        match parse_bridges(&raw) {
            Ok(v) => {
                ok += 1;
                assert_eq!(r.text('c'), None, "{}", r.id);
                assert_eq!(v.join("\n"), r.req_text('b'), "{}", r.id);
            }
            Err(e) => {
                errors += 1;
                assert_eq!(r.text('b'), None, "{}", r.id);
                assert_eq!(Some(e.to_string()), r.text('c'), "{}", r.id);
            }
        }
    }
    assert_eq!((ok, errors), (18, 11));
}

/// The seven cases of `ParseTests` of `test_b2_bridges.py`, literally.
#[test]
fn python_parse_tests_ported() {
    assert_eq!(
        parse_bridges("a1 b2;c3 d4\ne5 f6").unwrap(),
        ["a1 b2", "c3 d4", "e5 f6"]
    );
    assert_eq!(
        parse_bridges("Bridge x1 y2;BRIDGE x3 y4\nbridge x5 y6").unwrap(),
        ["x1 y2", "x3 y4", "x5 y6"]
    );
    assert_eq!(parse_bridges(";\n\n a1 b2 ;;\r\n").unwrap(), ["a1 b2"]);
    assert!(parse_bridges("").unwrap().is_empty());
    for bad in [
        "obfs4 SECRETVAL#c",
        "obfs4 SECRETVAL\"q",
        "obfs4 SECRETVAL\u{444}",
    ] {
        let e = parse_bridges(bad).unwrap_err();
        assert!(!e.to_string().contains("SECRETVAL"), "{e}");
    }
    for bad in ["Bridge", "Bridge   ", "bridge"] {
        let e = parse_bridges(bad).unwrap_err();
        let msg = e
            .to_string()
            .replace("after the Bridge prefix", "")
            .replace(ENV_BRIDGES, "");
        assert!(!msg.contains(bad.trim()), "{msg}");
        assert!(!msg.to_lowercase().contains("bridge"), "{msg}");
    }
    let r = parse_bridges("Bridge obfs4 192.0.2.1:443 AAAA cert=AAAA iat-mode=0").unwrap();
    assert_eq!(r.len(), 1);
    assert!(r[0].starts_with("obfs4 ") && !r[0].starts_with("Bridge "));
}

#[test]
fn parse_bridges_error_texts_are_verbatim() {
    assert_eq!(
        parse_bridges("a1;Bridge").unwrap_err().to_string(),
        "MYRTANA_BRIDGES: line No. 2 is empty after the Bridge prefix"
    );
    assert_eq!(
        parse_bridges("a1;b2;c3 #").unwrap_err().to_string(),
        "MYRTANA_BRIDGES: bridge line No. 3 contains invalid characters"
    );
}

#[test]
fn scrub_log_matches_python_reference() {
    let recs = records("scrub");
    assert_eq!(recs.len(), 37);
    for r in &recs {
        let bridges: Option<Vec<String>> = r.text('b').map(|s| {
            s.split('\n')
                .filter(|l| !l.is_empty())
                .map(str::to_owned)
                .collect()
        });
        let got = scrub_log(&r.req_text('a'), bridges.as_deref().unwrap_or(&[]));
        assert_eq!(got, r.req_text('c'), "{}", r.id);
    }
}

/// `ScrubTests` of `test_b2_bridges.py`: the bridge, the fingerprint, the addresses and the onion
/// name are gone from a log line; an ordinary line is unchanged.
#[test]
fn python_scrub_tests_ported() {
    let text = format!(
        "conn {FAKE1} via 192.0.2.1:443 fp {FP} cert=AAAAAAAAAAAAAAAAAAAA \
         host abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion \
         addr 203.0.113.9 end"
    );
    let out = scrub_log(&text, &[FAKE1.to_owned()]);
    for s in [
        "192.0.2.1",
        "203.0.113.9",
        FP,
        "AAAAAAAAAAAAAAAAAAAA",
        ".onion",
    ] {
        assert!(!out.contains(s), "{s} in {out}");
    }
    let out = scrub_log(
        "note PARTONE12345 here",
        &["obfs4 PARTONE12345 short".to_owned()],
    );
    assert!(!out.contains("PARTONE12345"));
    let t = "Bootstrapped 100% (done): Done";
    assert_eq!(scrub_log(t, &[FAKE1.to_owned()]), t);
    assert_eq!(scrub_log(t, &[]), t);
}

/// No value of a bridge reaches the scrubbed log: with the bridge list, every token of 8
/// characters or more is replaced even where the shape patterns would not match it; without the
/// list the shape patterns still remove addresses, fingerprints, onion names and cert values.
#[test]
fn bridge_values_do_not_reach_the_log() {
    let bridges = vec![FAKE1.to_owned(), FAKE2.to_owned()];
    let log = format!(
        "[warn] Bridge line failed: {FAKE1}\n[notice] reached {FAKE2} ok\n\
         [info] 192.0.2.1:443 and [2001:db8::7]:443 and {FP}~nick"
    );
    let out = scrub_log(&log, &bridges);
    for s in [
        "192.0.2.1",
        "198.51.100.7",
        "2001:db8",
        FP,
        &"B".repeat(40),
        &"A".repeat(44),
        &"B".repeat(44),
        "cert=A",
        "cert=B",
    ] {
        assert!(!out.contains(s), "{s:?} still in {out}");
    }
    assert!(out.contains("[bridge]"));
    // the non-secret words of the log survive
    for s in [
        "[warn]",
        "Bridge line failed",
        "[notice] reached",
        "ok",
        "[info]",
    ] {
        assert!(out.contains(s), "{s:?} lost in {out}");
    }
    // without the list: the shapes alone
    let shaped = scrub_log(&log, &[]);
    for s in [
        "192.0.2.1",
        "198.51.100.7",
        "2001:db8",
        FP,
        "cert=A",
        "cert=B",
        "iat-mode=0",
    ] {
        assert!(!shaped.contains(s), "{s:?} still in {shaped}");
    }
    // a token shorter than 8 is not a bridge secret: it stays
    assert_eq!(
        scrub_log("a obfs4 1234567 b", &["obfs4 1234567".to_owned()]),
        "a obfs4 1234567 b"
    );
    // the replacement is a plain text replace: the same token twice, both replaced
    assert_eq!(
        scrub_log("x TOKEN1234 y TOKEN1234", &["TOKEN1234".to_owned()]),
        "x [bridge] y [bridge]"
    );
}

#[test]
fn bridges_requested_follows_the_variable() {
    let none = |_: &str| None;
    assert!(!bridges_requested_with(&none).unwrap());
    let empty = env_of(vec![(ENV_BRIDGES, String::new())]);
    assert!(!bridges_requested_with(&empty).unwrap());
    let some = env_of(vec![(ENV_BRIDGES, FAKE1.to_owned())]);
    assert!(bridges_requested_with(&some).unwrap());
    let bad = env_of(vec![(ENV_BRIDGES, "a #".to_owned())]);
    assert_eq!(
        bridges_requested_with(&bad).unwrap_err().to_string(),
        "MYRTANA_BRIDGES: bridge line No. 1 contains invalid characters"
    );
}

#[cfg(windows)]
#[test]
fn bridge_config_matches_python_reference() {
    let recs = records("bcfg");
    assert_eq!(recs.len(), 14);
    let (mut some, mut none, mut errors) = (0, 0, 0);
    for r in &recs {
        let tree = Tree::new(&r.req_text('c'));
        let mut pairs = Vec::new();
        if let Some(b) = r.text('a') {
            pairs.push((ENV_BRIDGES, b));
        }
        if let Some(p) = r.text('b') {
            pairs.push((ENV_OBFS4_PATH, tree.sub(&p)));
        }
        let env = env_of(pairs);
        match bridge_config_with(&env) {
            Ok(Some(cfg)) => {
                some += 1;
                let text = cfg.text.replace(tree.base_str(), "{B}");
                assert_eq!(Some(text), r.text('d'), "{}", r.id);
                assert_eq!(
                    cfg.cwd.as_deref().map(|p| tree.rel(p)),
                    r.text('e'),
                    "{}",
                    r.id
                );
                assert_eq!(cfg.count().to_string(), r.req_text('g'), "{}", r.id);
                assert_eq!(cfg.bridges.len(), cfg.count());
                assert!(cfg.text.ends_with('\n'));
            }
            Ok(None) => {
                none += 1;
                assert_eq!(r.text('d'), None, "{}", r.id);
                assert_eq!(r.text('f'), None, "{}", r.id);
                assert_eq!(r.req_text('g'), "0", "{}", r.id);
            }
            Err(e) => {
                errors += 1;
                let shown = e.to_string().replace(tree.base_str(), "{B}");
                assert_eq!(Some(e.to_string()), r.text('f'), "{}", r.id);
                assert!(!shown.contains("{B}"), "{}: a path in the text", r.id);
                // no bridge value in the text
                assert!(
                    !shown.contains("192.0.2.1") && !shown.contains(FP),
                    "{}",
                    r.id
                );
            }
        }
    }
    assert_eq!((some, none, errors), (4, 3, 7));
}

#[cfg(windows)]
#[test]
fn torrc_dir_matches_python_reference() {
    use myrtana_tor::bridges::torrc_dir;
    let recs = records("torrcdir");
    assert_eq!(recs.len(), 9);
    let mut diverged = 0;
    for r in &recs {
        let tree = Tree::new("");
        let arg = tree.sub(&r.req_text('a'));
        match torrc_dir(std::path::Path::new(&arg)) {
            Ok(p) => {
                let got = p.to_string_lossy().replace(tree.base_str(), "{B}");
                if r.id == "torrcdir-trailing-slash" {
                    // KNOWN DIVERGENCE (src/bridges.rs `abspath`): Python's `os.path.abspath`
                    // normalizes the path and drops the trailing separator ("{B}\data"); Rust's
                    // `std::path::absolute` keeps it ("{B}\data\"). Pinned both ways, so that a
                    // change on either side shows. The directory is the same one for tor.
                    assert_eq!(r.text('b').as_deref(), Some("{B}\\data"), "{}", r.id);
                    assert_eq!(got, "{B}\\data\\", "{}", r.id);
                    diverged += 1;
                    continue;
                }
                assert_eq!(Some(got), r.text('b'), "{}", r.id);
                assert_eq!(r.text('c'), None, "{}", r.id);
            }
            Err(e) => {
                let got = e.to_string().replace(tree.base_str(), "{B}");
                assert_eq!(Some(got), r.text('c'), "{}", r.id);
                assert_eq!(r.text('b'), None, "{}", r.id);
            }
        }
    }
    assert_eq!(diverged, 1, "the known divergence must still be seen");
}

/// `test_path_with_space` of `test_b2_bridges.py`, on the fallback of the port: no 8.3 short name,
/// so tor starts in the directory of the file and the torrc names only the file.
#[test]
fn path_with_a_space_takes_the_fallback() {
    let tree = Tree::new("my tools/lyrebird.exe");
    let exe = tree.base.join("my tools").join("lyrebird.exe");
    let env = env_of(vec![
        (ENV_BRIDGES, FAKE1.to_owned()),
        (ENV_OBFS4_PATH, exe.to_string_lossy().into_owned()),
    ]);
    let cfg: BridgeConfig = bridge_config_with(&env).unwrap().expect("bridges");
    let line = cfg
        .text
        .lines()
        .find(|l| l.starts_with("ClientTransportPlugin"))
        .expect("plugin line");
    let exec = line
        .strip_prefix("ClientTransportPlugin obfs4 exec ")
        .unwrap();
    assert!(!exec.contains(' '));
    assert!(["lyrebird.exe", "./lyrebird.exe"].contains(&exec), "{exec}");
    assert_eq!(
        cfg.cwd.as_deref(),
        Some(tree.base.join("my tools").as_path())
    );
    assert_eq!(cfg.text.lines().next(), Some("UseBridges 1"));
}

/// `ConfigTests.test_ok` and friends of `test_b2_bridges.py` on a path without a space.
#[test]
fn python_config_tests_ported() {
    let tree = Tree::new("tools/lyrebird.exe");
    let exe = tree.base.join("tools").join("lyrebird.exe");
    let exe_s = exe.to_string_lossy().into_owned();

    // none without the variable (also when only the path is given)
    let none = |_: &str| None;
    assert!(bridge_config_with(&none).unwrap().is_none());
    let only_path = env_of(vec![(ENV_OBFS4_PATH, exe_s.clone())]);
    assert!(bridge_config_with(&only_path).unwrap().is_none());

    // the path variable is missing
    let env = env_of(vec![(ENV_BRIDGES, FAKE1.to_owned())]);
    let msg = bridge_config_with(&env).unwrap_err().to_string();
    assert_eq!(
        msg,
        "MYRTANA_BRIDGES is set, but MYRTANA_OBFS4_PATH is not: give the path to the obfs4 client"
    );
    assert!(!msg.contains("192.0.2.1") && !msg.contains(FP));

    // a file that does not exist: the file name only, not the directory
    let missing = tree.base.join("sub").join("nolyre.exe");
    let env = env_of(vec![
        (ENV_BRIDGES, FAKE1.to_owned()),
        (ENV_OBFS4_PATH, missing.to_string_lossy().into_owned()),
    ]);
    let msg = bridge_config_with(&env).unwrap_err().to_string();
    assert!(msg.contains("nolyre.exe"), "{msg}");
    assert!(!msg.contains(tree.base_str()), "{msg}");
    assert!(!msg.contains("192.0.2.1"), "{msg}");
    assert_eq!(
        msg,
        "MYRTANA_OBFS4_PATH points to a file that does not exist (\u{2026}\\nolyre.exe)"
    );

    // ok: two bridges, the optional prefix is dropped
    let env = env_of(vec![
        (ENV_BRIDGES, format!("Bridge {FAKE1};{FAKE2}")),
        (ENV_OBFS4_PATH, exe_s.clone()),
    ]);
    let cfg = bridge_config_with(&env).unwrap().expect("config");
    let lines: Vec<&str> = cfg.text.lines().collect();
    assert!(lines.contains(&"UseBridges 1"));
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("ClientTransportPlugin obfs4 exec "))
    );
    let bridge_lines: Vec<&str> = lines
        .iter()
        .copied()
        .filter(|l| l.starts_with("Bridge "))
        .collect();
    assert_eq!(
        bridge_lines,
        [format!("Bridge {FAKE1}"), format!("Bridge {FAKE2}")]
    );
    assert!(!cfg.text.contains("Bridge Bridge"));
    assert_eq!(cfg.bridges, [FAKE1, FAKE2]);
    assert_eq!(cfg.count(), 2);
    assert!(cfg.cwd.is_none());
    assert!(!format!("{cfg:?}").contains("192.0.2.1"));
    assert_eq!(format!("{cfg:?}"), "BridgeConfig(bridges=2, cwd=None)");
}
