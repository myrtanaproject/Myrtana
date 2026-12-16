//! Task 304 (trademark rules of The Tor Project): the two attribution lines are the exact texts,
//! the link is torproject.org, and the window has no Tor logo (only the neutral status circles).

use myrtana_window::{TOR_NOT_ENDORSED_LINE, TOR_PROJECT_URL, TOR_TRADEMARK_LINE};

#[test]
fn the_attribution_lines_are_the_exact_texts() {
    assert_eq!(
        TOR_TRADEMARK_LINE,
        "Tor is a trademark of The Tor Project; all rights reserved."
    );
    assert_eq!(
        TOR_NOT_ENDORSED_LINE,
        "This product is not endorsed or sponsored by, or affiliated with, the Tor Project."
    );
    assert_eq!(TOR_PROJECT_URL, "https://torproject.org");
}

#[test]
fn no_tor_logo_is_bundled_with_the_window() {
    let assets = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/icons");
    let names: Vec<String> = std::fs::read_dir(&assets)
        .expect("icons folder")
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect();
    assert!(
        names.iter().all(|n| !n.to_lowercase().contains("onion")),
        "no onion logo: {names:?}"
    );
    assert!(
        names.iter().all(|n| !n.to_lowercase().contains("tor-logo")),
        "no Tor logo file: {names:?}"
    );
}
