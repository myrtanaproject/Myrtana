//! Log hygiene: the analogue of `tor_control._StemTraceFilter` and `tor_bridges.scrub_log`.
//!
//! stem logs every control command and reply at its TRACE level; `_StemTraceFilter` drops those
//! records because ADD_ONION carries the onion key (and AUTHENTICATE the cookie response). This
//! crate has no logger: the socket layer ([`crate::control`]) never formats a command or a reply
//! into any text, the secret-bearing values ([`crate::SecretCommand`], the cookie, the replies,
//! the bridge configuration) have a redacted `Debug`, and the only text a caller may log about a
//! command is [`redact_control_line`] (the verb alone).
//!
//! [`scrub_log`] is `tor_bridges.scrub_log` for the tor log file (bridge tokens, fingerprints,
//! .onion names, `cert=` / `iat-mode=`, IPv6 and IPv4 addresses).

/// The text a log may carry for a control command or reply line: its verb (a run of
/// `[A-Z0-9_+]`) and, when there is anything after it, `" [redacted]"`; anything else ->
/// `"[command]"`. Never contains an argument (key, cookie response, nonce, address, bridge).
pub fn redact_control_line(line: &str) -> String {
    let (verb, rest) = line.split_once(' ').unwrap_or((line, ""));
    let verb_ok = !verb.is_empty()
        && verb
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_' || b == b'+');
    let mut out = if verb_ok {
        verb.to_owned()
    } else {
        "[command]".to_owned()
    };
    if verb_ok && !rest.is_empty() {
        out.push_str(" [redacted]");
    }
    out
}

// --- scrub_log: a small backtracking matcher for the five fixed patterns ----------------------

/// Python `\w` of a `str` pattern (`isalnum()` or '_'), approximated by Rust's Unicode
/// `is_alphanumeric` (it also counts the Other_Alphabetic marks, which Python does not).
fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Python `\d`: ASCII digits here (Python: any Unicode decimal digit; the tor log is ASCII).
fn is_digit(c: char) -> bool {
    c.is_ascii_digit()
}

/// The case folding of `re.IGNORECASE` for the ASCII letters of the onion pattern: ASCII letters,
/// plus U+017F (long s) -> 's', U+212A (Kelvin) -> 'k', U+0130 / U+0131 -> 'i' (sre's fixes).
fn fold(c: char) -> Option<char> {
    match c {
        'a'..='z' => Some(c),
        'A'..='Z' => Some(c.to_ascii_lowercase()),
        '\u{17f}' => Some('s'),
        '\u{212a}' => Some('k'),
        '\u{130}' | '\u{131}' => Some('i'),
        _ => None,
    }
}

enum N {
    Ch(char),
    /// a char equal to this ASCII letter under `re.IGNORECASE`
    Fold(char),
    Class(fn(char) -> bool),
    Rep(fn(char) -> bool, usize, usize),
    Bound,
    Opt(Vec<N>),
    Alt(Vec<Vec<N>>),
}

fn boundary(s: &[char], pos: usize) -> bool {
    let before = pos > 0 && is_word(s[pos - 1]);
    let after = pos < s.len() && is_word(s[pos]);
    before != after
}

fn m(s: &[char], pos: usize, nodes: &[N], k: &dyn Fn(usize) -> Option<usize>) -> Option<usize> {
    let Some((n, rest)) = nodes.split_first() else {
        return k(pos);
    };
    let one = |p: &dyn Fn(char) -> bool| -> Option<usize> {
        if pos < s.len() && p(s[pos]) {
            m(s, pos + 1, rest, k)
        } else {
            None
        }
    };
    match n {
        N::Ch(c) => one(&|x| x == *c),
        N::Fold(c) => one(&|x| fold(x) == Some(*c)),
        N::Class(p) => one(p),
        N::Rep(p, min, max) => {
            let mut cnt = 0;
            while cnt < *max && pos + cnt < s.len() && p(s[pos + cnt]) {
                cnt += 1;
            }
            (*min..=cnt).rev().find_map(|c| m(s, pos + c, rest, k))
        }
        N::Bound => {
            if boundary(s, pos) {
                m(s, pos, rest, k)
            } else {
                None
            }
        }
        N::Opt(inner) => m(s, pos, inner, &|p| m(s, p, rest, k)).or_else(|| m(s, pos, rest, k)),
        N::Alt(alts) => alts
            .iter()
            .find_map(|a| m(s, pos, a, &|p| m(s, p, rest, k))),
    }
}

/// `re.sub(pattern, repl, text)` for a pattern that never matches empty.
fn sub(s: &[char], pat: &[N], repl: &dyn Fn(&[char]) -> String) -> Vec<char> {
    let mut out = Vec::with_capacity(s.len());
    let mut pos = 0;
    while pos < s.len() {
        match m(s, pos, pat, &Some) {
            Some(end) if end > pos => {
                out.extend(repl(&s[pos..end]).chars());
                pos = end;
            }
            _ => {
                out.push(s[pos]);
                pos += 1;
            }
        }
    }
    out
}

fn lit(text: &str) -> Vec<N> {
    text.chars().map(N::Ch).collect()
}

/// `_FP_RE = \$?\b[0-9A-Fa-f]{40}\b(?:[~=][A-Za-z0-9]+)?`
fn fp_re() -> Vec<N> {
    vec![
        N::Opt(vec![N::Ch('$')]),
        N::Bound,
        N::Rep(|c| c.is_ascii_hexdigit(), 40, 40),
        N::Bound,
        N::Opt(vec![
            N::Class(|c| c == '~' || c == '='),
            N::Rep(|c| c.is_ascii_alphanumeric(), 1, usize::MAX),
        ]),
    ]
}

/// `_ONION_RE = \b[a-z2-7]{16,56}\.onion\b` with `re.IGNORECASE`.
fn onion_re() -> Vec<N> {
    let mut v = vec![
        N::Bound,
        N::Rep(|c| fold(c).is_some() || ('2'..='7').contains(&c), 16, 56),
        N::Ch('.'),
    ];
    v.extend("onion".chars().map(N::Fold));
    v.push(N::Bound);
    v
}

/// `_CERT_RE = \b(cert|iat-mode)=\S+`
fn cert_re() -> Vec<N> {
    vec![
        N::Bound,
        N::Alt(vec![lit("cert"), lit("iat-mode")]),
        N::Ch('='),
        N::Rep(|c| !crate::path::py_is_space(c), 1, usize::MAX),
    ]
}

/// `_IPV6_RE = \[[0-9A-Fa-f:]{2,}\](?::\d+)?`
fn ipv6_re() -> Vec<N> {
    vec![
        N::Ch('['),
        N::Rep(|c| c.is_ascii_hexdigit() || c == ':', 2, usize::MAX),
        N::Ch(']'),
        N::Opt(vec![N::Ch(':'), N::Rep(is_digit, 1, usize::MAX)]),
    ]
}

/// `_IPV4_RE = \b\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?\b`
fn ipv4_re() -> Vec<N> {
    let mut v = vec![N::Bound, N::Rep(is_digit, 1, 3)];
    for _ in 0..3 {
        v.push(N::Ch('.'));
        v.push(N::Rep(is_digit, 1, 3));
    }
    v.push(N::Opt(vec![N::Ch(':'), N::Rep(is_digit, 1, usize::MAX)]));
    v.push(N::Bound);
    v
}

/// `tor_bridges.scrub_log(text, bridges)`: every token of 8 characters or more of every bridge
/// line -> `[bridge]`; then fingerprints -> `[fp]`, `.onion` names -> `[onion]`,
/// `cert=` / `iat-mode=` values -> `[x]`, IPv6 -> `[addr]`, IPv4 -> `[addr]` (that order).
pub fn scrub_log(text: &str, bridges: &[String]) -> String {
    let mut text = text.to_owned();
    for b in bridges {
        for token in b.split(crate::path::py_is_space).filter(|t| !t.is_empty()) {
            if token.chars().count() >= 8 {
                text = text.replace(token, "[bridge]");
            }
        }
    }
    let mut s: Vec<char> = text.chars().collect();
    s = sub(&s, &fp_re(), &|_| "[fp]".to_owned());
    s = sub(&s, &onion_re(), &|_| "[onion]".to_owned());
    s = sub(&s, &cert_re(), &|m| {
        if m[0] == 'c' {
            "cert=[x]"
        } else {
            "iat-mode=[x]"
        }
        .to_owned()
    });
    s = sub(&s, &ipv6_re(), &|_| "[addr]".to_owned());
    s = sub(&s, &ipv4_re(), &|_| "[addr]".to_owned());
    s.into_iter().collect()
}
