//! Task 232, stage 6.1: the search of the tor executable (`find_in_path_with`, `tor_path_with`),
//! the port of `test_tor_path_search.py` (pre-audit L10) plus the Python reference
//! `tests/data/proto_232/py_ref_232.json` (kinds `find` and `torpath`, made by
//! `gen_tor_232.py` from the real `tor_control.py` on the same file trees).
//!
//! The reference was made on Windows with `platform="win32"` and Windows path templates
//! (`{B}\bin`, `;`), so the vector tests are compiled on Windows only (`#[cfg(windows)]`); on
//! another host the tests of the platform-independent behaviour at the end still run. No Tor is
//! needed: the files are empty stubs in a temporary tree under `target/tmp`.

mod support_232;

use std::path::Path;

use myrtana_tor::path::{
    DEFAULT_PATHEXT, ENV_TOR_PATH, Platform, find_in_path_with, tor_path_with,
};
use myrtana_tor::texts;
#[cfg(windows)]
use support_232::records;
use support_232::{Tree, env_of};

#[cfg(windows)]
fn platform_of(name: &str) -> Platform {
    match name {
        "win32" => Platform::Win32,
        "linux" => Platform::Other,
        other => panic!("unknown platform {other}"),
    }
}

/// Every `find` record of the Python reference: the same tree, the same PATH / PATHEXT.
#[cfg(windows)]
#[test]
fn find_in_path_matches_python_reference() {
    let recs = records("find");
    assert_eq!(recs.len(), 37);
    for r in &recs {
        let tree = Tree::new(&r.req_text('b'));
        let mut pairs = Vec::new();
        if let Some(p) = r.text('c') {
            pairs.push(("PATH", tree.sub(&p)));
        }
        if let Some(e) = r.text('d') {
            pairs.push(("PATHEXT", e));
        }
        let env = env_of(pairs);
        let got = find_in_path_with(&r.req_text('a'), &env, platform_of(&r.req_text('e')));
        assert_eq!(got.as_deref().map(|p| tree.rel(p)), r.text('f'), "{}", r.id);
    }
}

/// `tor_path_with`: `MYRTANA_TOR_PATH` first (stripped, must be an existing file), then PATH;
/// the error texts are the Python texts word for word (no path in them).
#[cfg(windows)]
#[test]
fn tor_path_matches_python_reference() {
    let recs = records("torpath");
    assert_eq!(recs.len(), 12);
    let mut errors = 0;
    for r in &recs {
        let tree = Tree::new(&r.req_text('c'));
        let mut pairs = vec![("PATH", tree.sub(&r.req_text('b')))];
        if let Some(e) = r.text('d') {
            pairs.push(("PATHEXT", e));
        }
        if let Some(t) = r.text('a') {
            pairs.push((ENV_TOR_PATH, tree.sub(&t)));
        }
        let env = env_of(pairs);
        match tor_path_with(&env, Platform::Win32) {
            Ok(p) => {
                assert_eq!(Some(tree.rel(&p)), r.text('e'), "{}", r.id);
                assert_eq!(r.text('f'), None, "{}", r.id);
            }
            Err(e) => {
                errors += 1;
                assert_eq!(Some(e.to_string()), r.text('f'), "{}", r.id);
                assert_eq!(r.text('e'), None, "{}", r.id);
                // no path leaves the function in the text
                assert!(!e.to_string().contains(tree.base_str()), "{}", r.id);
            }
        }
    }
    assert_eq!(errors, 6);
}

#[test]
fn missing_tor_path_text_is_verbatim() {
    let tree = Tree::new("");
    let missing = tree.base.join("nodir").join("tor.exe");
    let env = env_of(vec![(ENV_TOR_PATH, missing.to_string_lossy().into_owned())]);
    let err = tor_path_with(&env, Platform::host()).unwrap_err();
    assert_eq!(
        err.to_string(),
        "Tor not found: MYRTANA_TOR_PATH points to a file that does not exist"
    );
    assert_eq!(err.to_string(), texts::TOR_PATH_MISSING_FILE);
    // a directory is not a file either
    let dir = env_of(vec![(ENV_TOR_PATH, tree.base_str().to_owned())]);
    assert_eq!(
        tor_path_with(&dir, Platform::host())
            .unwrap_err()
            .to_string(),
        texts::TOR_PATH_MISSING_FILE
    );
}

#[test]
fn tor_not_found_text_is_verbatim() {
    let env = env_of(vec![("PATH", String::new())]);
    let err = tor_path_with(&env, Platform::host()).unwrap_err();
    assert_eq!(
        err.to_string(),
        "Tor not found: set MYRTANA_TOR_PATH or add tor to PATH"
    );
    // an unset PATH is an empty one
    let none = |_: &str| None;
    assert_eq!(
        tor_path_with(&none, Platform::host())
            .unwrap_err()
            .to_string(),
        texts::TOR_NOT_FOUND
    );
}

#[test]
fn constants_are_the_python_ones() {
    assert_eq!(ENV_TOR_PATH, "MYRTANA_TOR_PATH");
    assert_eq!(DEFAULT_PATHEXT, ".COM;.EXE;.BAT;.CMD");
}

/// A relative PATH entry that really resolves to a directory with a tor in it (from the current
/// directory) is still skipped; the same directory as an absolute entry is found. This is the
/// L10 property that the vector cannot show (it has no way to chdir): the skip is by syntax.
#[test]
fn relative_entry_that_resolves_is_skipped() {
    let tree = Tree::new("bin/tor.exe,bin/tor");
    let cwd = std::env::current_dir().expect("cwd");
    let rel = relative_from(&cwd, &tree.base.join("bin"));
    assert!(
        cwd.join(&rel).join("tor").is_file(),
        "precondition: the relative entry must resolve to the file"
    );
    let sep = if cfg!(windows) { ";" } else { ":" };
    let rel_s = rel.to_string_lossy().into_owned();
    for platform in [Platform::host(), Platform::Other] {
        let env = env_of(vec![
            ("PATH", rel_s.clone()),
            ("PATHEXT", ".EXE".to_owned()),
        ]);
        assert_eq!(find_in_path_with("tor", &env, platform), None);
        // the relative entry first, the absolute one second: the absolute one wins
        let both = env_of(vec![
            (
                "PATH",
                format!("{rel_s}{sep}{}", tree.base.join("bin").display()),
            ),
            ("PATHEXT", ".EXE".to_owned()),
        ]);
        let got = find_in_path_with("tor", &both, platform).expect("found");
        assert!(got.is_absolute(), "{}", got.display());
    }
}

/// The path of `target` relative to `from` made of `..` and the rest (both absolute, one drive).
fn relative_from(from: &Path, target: &Path) -> std::path::PathBuf {
    let a: Vec<_> = from.components().collect();
    let b: Vec<_> = target.components().collect();
    let common = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    assert!(
        common > 0,
        "the current directory and the temporary tree must share a root"
    );
    let mut out = std::path::PathBuf::new();
    for _ in common..a.len() {
        out.push("..");
    }
    for c in &b[common..] {
        out.push(c);
    }
    out
}

/// A name with a directory part is never searched (`os.path.dirname(name)` is not empty).
#[test]
fn name_with_directory_is_not_searched() {
    let tree = Tree::new("bin/tor.exe,bin/tor");
    let env = env_of(vec![
        ("PATH", tree.base.join("bin").to_string_lossy().into_owned()),
        ("PATHEXT", ".EXE".to_owned()),
    ]);
    for name in ["./tor", "bin/tor", "/tor", "a/b/tor.exe"] {
        assert_eq!(
            find_in_path_with(name, &env, Platform::host()),
            None,
            "{name}"
        );
    }
}

/// The process-environment wrappers agree with the injected ones (smoke: no panic, absolute
/// result when found). Nothing is asserted about whether a tor is installed.
#[test]
fn process_environment_wrappers_run() {
    if let Some(p) = myrtana_tor::path::find_in_path("tor") {
        assert!(p.is_absolute());
    }
    let _ = myrtana_tor::path::tor_path();
}
