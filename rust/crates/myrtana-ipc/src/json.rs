//! JSON of the command protocol: the subset `json.dumps` / `json.loads` of `core_ipc.py` produce
//! and accept. The workspace has no JSON library (as `myrtana-store::node_list`): a small parser
//! and writer.
//!
//! Writing is `json.dumps(obj, ensure_ascii=False, separators=(",", ":"))`: no spaces, non-ASCII
//! characters as they are, keys in insertion order. Reading is `json.loads` (strict strings: no
//! raw control characters); in an object a repeated key keeps its first position and takes the
//! last value (a Python `dict`).
//!
//! Differences from Python (task 236): an integer outside `i64` and every number with a fraction
//! or an exponent are [`Json::Float`] (`f64`); a float is written by Rust's formatting (`1.0`,
//! `0.1`), which may differ from Python's `repr` in the exponent form (`1e+16`). `NaN`,
//! `Infinity`, `-Infinity` are read and written as Python does. A lone surrogate escape
//! (`"\ud800"`) is refused (Rust strings cannot hold it).
//!
//! Task 283 (SEC-01): the password and the mnemonic travel in these values. A [`Map`] wipes its
//! keys and values when dropped ([`Zeroize`]: volatile writes over the whole capacity); the parser
//! reserves each string once (no growth, so no freed copies of a secret) and wipes a partial value
//! on a refusal; the writer grows its buffer by a wiping copy.

use std::fmt;
use std::fmt::Write as _;

use zeroize::{Zeroize, Zeroizing};

/// A JSON value. `Debug` is written by hand (task 285, SEC-12): see [`Map`].
#[derive(Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    /// An integer that fits in `i64`.
    Int(i64),
    /// Any other number.
    Float(f64),
    Str(String),
    Arr(Vec<Json>),
    /// An object: keys in insertion order, no duplicates.
    Obj(Map),
}

/// A JSON object: `(key, value)` pairs in insertion order, keys unique.
///
/// Task 285 (SEC-12): `Debug` is written by hand. It has the shape of the former derived one
/// (`Map([("k", Int(1))])`), but the value of a secret key ([`is_secret_key`]: the password, the
/// mnemonic, a card, an import token, ...) is shown as `"***"`, whatever its type.
#[derive(Clone, PartialEq, Default)]
pub struct Map(Vec<(String, Json)>);

/// The text shown by `Debug` in place of a secret value.
pub const MASKED: &str = "***";

/// Task 285 (SEC-12): `true` for a key whose value `Debug` must not show. Case-insensitive
/// substrings: `pass` (`password`, `password_again`, `passphrase`, `passwd`), `pwd`,
/// `mnemonic`, `phrase`, `card`, `token`, `secret`, `seed`, `kek`, `private`. A broad match only
/// hides more.
pub fn is_secret_key(key: &str) -> bool {
    const PARTS: [&str; 10] = [
        "pass", "pwd", "mnemonic", "phrase", "card", "token", "secret", "seed", "kek", "private",
    ];
    let lower = key.to_ascii_lowercase();
    PARTS.iter().any(|p| lower.contains(p))
}

impl fmt::Debug for Json {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Json::Null => f.write_str("Null"),
            Json::Bool(b) => f.debug_tuple("Bool").field(b).finish(),
            Json::Int(i) => f.debug_tuple("Int").field(i).finish(),
            Json::Float(x) => f.debug_tuple("Float").field(x).finish(),
            Json::Str(s) => f.debug_tuple("Str").field(s).finish(),
            Json::Arr(a) => f.debug_tuple("Arr").field(a).finish(),
            Json::Obj(m) => f.debug_tuple("Obj").field(m).finish(),
        }
    }
}

impl fmt::Debug for Map {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        /// One `(key, value)` pair, the value masked for a secret key.
        struct Pair<'a>(&'a str, &'a Json);
        impl fmt::Debug for Pair<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let mut t = f.debug_tuple("");
                t.field(&self.0);
                if is_secret_key(self.0) {
                    t.field(&MASKED);
                } else {
                    t.field(self.1);
                }
                t.finish()
            }
        }
        /// The list of pairs.
        struct Pairs<'a>(&'a [(String, Json)]);
        impl fmt::Debug for Pairs<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_list()
                    .entries(self.0.iter().map(|(k, v)| Pair(k, v)))
                    .finish()
            }
        }
        f.debug_tuple("Map").field(&Pairs(&self.0)).finish()
    }
}

impl Map {
    /// An empty object.
    pub fn new() -> Self {
        Self(Vec::new())
    }

    /// `dict[key] = value`: a present key keeps its position and takes the new value.
    pub fn insert(&mut self, key: impl Into<String>, value: Json) {
        let key = key.into();
        if let Some(slot) = self.0.iter_mut().find(|(k, _)| *k == key) {
            // Task 283: the replaced value is wiped before it is freed.
            let mut old = std::mem::replace(&mut slot.1, value);
            old.zeroize();
        } else {
            self.0.push((key, value));
        }
    }

    /// `dict.get(key)`.
    pub fn get(&self, key: &str) -> Option<&Json> {
        self.0.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// `dict.pop(key, None)`.
    pub fn remove(&mut self, key: &str) -> Option<Json> {
        let i = self.0.iter().position(|(k, _)| k == key)?;
        Some(self.0.remove(i).1)
    }

    /// The number of keys.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// `true` if there are no keys.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The pairs in insertion order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Json)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v))
    }

    /// The keys in insertion order.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|(k, _)| k.as_str())
    }
}

/// Task 283: every key and every value is wiped (the whole capacity of each string); the map is
/// left empty.
impl Zeroize for Map {
    fn zeroize(&mut self) {
        for (k, v) in &mut self.0 {
            k.zeroize();
            v.zeroize();
        }
        self.0.clear();
    }
}

/// Task 283: a dropped map (a request with the password or the mnemonic, a reply with the
/// mnemonic, their copies) leaves no readable bytes behind.
impl Drop for Map {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Task 283: strings (the whole capacity), arrays and objects are wiped; a scalar becomes
/// `Null`.
impl Zeroize for Json {
    fn zeroize(&mut self) {
        match self {
            Json::Str(s) => s.zeroize(),
            Json::Arr(a) => {
                for v in a.iter_mut() {
                    v.zeroize();
                }
                a.clear();
            }
            Json::Obj(m) => m.zeroize(),
            Json::Null | Json::Bool(_) | Json::Int(_) | Json::Float(_) => *self = Json::Null,
        }
    }
}

impl<K: Into<String>> FromIterator<(K, Json)> for Map {
    fn from_iter<I: IntoIterator<Item = (K, Json)>>(iter: I) -> Self {
        let mut m = Map::new();
        for (k, v) in iter {
            m.insert(k, v);
        }
        m
    }
}

impl From<&str> for Json {
    fn from(v: &str) -> Self {
        Json::Str(v.to_owned())
    }
}

impl From<String> for Json {
    fn from(v: String) -> Self {
        Json::Str(v)
    }
}

impl From<bool> for Json {
    fn from(v: bool) -> Self {
        Json::Bool(v)
    }
}

impl From<i64> for Json {
    fn from(v: i64) -> Self {
        Json::Int(v)
    }
}

impl From<Map> for Json {
    fn from(v: Map) -> Self {
        Json::Obj(v)
    }
}

impl Json {
    /// `bool(value)` of Python.
    pub fn truthy(&self) -> bool {
        match self {
            Json::Null => false,
            Json::Bool(b) => *b,
            Json::Int(i) => *i != 0,
            Json::Float(f) => *f != 0.0,
            Json::Str(s) => !s.is_empty(),
            Json::Arr(a) => !a.is_empty(),
            Json::Obj(o) => !o.is_empty(),
        }
    }

    /// The string, if the value is a string.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    /// The object, if the value is an object.
    pub fn as_obj(&self) -> Option<&Map> {
        match self {
            Json::Obj(m) => Some(m),
            _ => None,
        }
    }

    /// `json.dumps(self, ensure_ascii=False, separators=(",", ":"))`.
    ///
    /// Task 283: the text grows by a wiping copy ([`Out`]): no freed buffer keeps a part of it.
    pub fn write(&self) -> String {
        let mut s = Out(Zeroizing::new(String::new()));
        self.write_into(&mut s);
        std::mem::take(&mut *s.0)
    }

    fn write_into(&self, s: &mut Out) {
        match self {
            Json::Null => s.push_str("null"),
            Json::Bool(true) => s.push_str("true"),
            Json::Bool(false) => s.push_str("false"),
            Json::Int(i) => {
                let _ = write!(s, "{i}");
            }
            Json::Float(f) => {
                if f.is_nan() {
                    s.push_str("NaN");
                } else if f.is_infinite() {
                    s.push_str(if *f > 0.0 { "Infinity" } else { "-Infinity" });
                } else if f.fract() == 0.0 && f.abs() < 1e16 {
                    let _ = write!(s, "{f:.1}");
                } else {
                    let _ = write!(s, "{f}");
                }
            }
            Json::Str(v) => write_str(s, v),
            Json::Arr(a) => {
                s.push('[');
                for (i, v) in a.iter().enumerate() {
                    if i > 0 {
                        s.push(',');
                    }
                    v.write_into(s);
                }
                s.push(']');
            }
            Json::Obj(m) => {
                s.push('{');
                for (i, (k, v)) in m.iter().enumerate() {
                    if i > 0 {
                        s.push(',');
                    }
                    write_str(s, k);
                    s.push(':');
                    v.write_into(s);
                }
                s.push('}');
            }
        }
    }

    /// `json.loads(text)`; `None` if the text is not JSON.
    pub fn parse(text: &str) -> Option<Json> {
        let mut p = Parser {
            s: text.as_bytes(),
            i: 0,
        };
        p.ws();
        let v = p.value(0)?;
        p.ws();
        (p.i == p.s.len()).then_some(v)
    }
}

/// Task 283: the output buffer of [`Json::write`]. It never grows in place: a full buffer is
/// copied into a larger one and the old one is wiped (a `String` growing by itself would free its
/// old buffer, with the password in it, unwiped).
struct Out(Zeroizing<String>);

impl Out {
    fn reserve(&mut self, more: usize) {
        let need = self.0.len() + more;
        if need <= self.0.capacity() {
            return;
        }
        let cap = need.max(self.0.capacity() * 2).max(64);
        let mut next = String::with_capacity(cap);
        next.push_str(&self.0);
        // The old buffer, dropped by the assignment, is wiped by `Zeroizing`.
        self.0 = Zeroizing::new(next);
    }

    fn push_str(&mut self, v: &str) {
        self.reserve(v.len());
        self.0.push_str(v);
    }

    fn push(&mut self, c: char) {
        self.reserve(c.len_utf8());
        self.0.push(c);
    }
}

impl std::fmt::Write for Out {
    fn write_str(&mut self, v: &str) -> std::fmt::Result {
        self.push_str(v);
        Ok(())
    }
}

/// A JSON string as `json.dumps(ensure_ascii=False)`.
fn write_str(s: &mut Out, v: &str) {
    s.push('"');
    for c in v.chars() {
        match c {
            '"' => s.push_str("\\\""),
            '\\' => s.push_str("\\\\"),
            '\n' => s.push_str("\\n"),
            '\r' => s.push_str("\\r"),
            '\t' => s.push_str("\\t"),
            '\x08' => s.push_str("\\b"),
            '\x0c' => s.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(s, "\\u{:04x}", c as u32);
            }
            c => s.push(c),
        }
    }
    s.push('"');
}

/// The nesting limit (Python would raise `RecursionError`; here the request is malformed).
const MAX_DEPTH: usize = 512;

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while matches!(self.s.get(self.i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn eat(&mut self, lit: &str) -> bool {
        if self.s[self.i..].starts_with(lit.as_bytes()) {
            self.i += lit.len();
            true
        } else {
            false
        }
    }

    fn value(&mut self, depth: usize) -> Option<Json> {
        if depth > MAX_DEPTH {
            return None;
        }
        match *self.s.get(self.i)? {
            b'{' => self.object(depth),
            b'[' => self.array(depth),
            b'"' => self.string().map(Json::Str),
            b'n' if self.eat("null") => Some(Json::Null),
            b't' if self.eat("true") => Some(Json::Bool(true)),
            b'f' if self.eat("false") => Some(Json::Bool(false)),
            b'N' if self.eat("NaN") => Some(Json::Float(f64::NAN)),
            b'I' if self.eat("Infinity") => Some(Json::Float(f64::INFINITY)),
            b'-' if self.eat("-Infinity") => Some(Json::Float(f64::NEG_INFINITY)),
            b'-' | b'0'..=b'9' => self.number(),
            _ => None,
        }
    }

    fn object(&mut self, depth: usize) -> Option<Json> {
        self.i += 1;
        let mut m = Map::new();
        self.ws();
        if self.eat("}") {
            return Some(Json::Obj(m));
        }
        loop {
            self.ws();
            if self.s.get(self.i) != Some(&b'"') {
                return None;
            }
            let k = self.string()?;
            self.ws();
            if !self.eat(":") {
                return None;
            }
            self.ws();
            let v = self.value(depth + 1)?;
            m.insert(k, v);
            self.ws();
            if self.eat("}") {
                return Some(Json::Obj(m));
            }
            if !self.eat(",") {
                return None;
            }
        }
    }

    fn array(&mut self, depth: usize) -> Option<Json> {
        self.i += 1;
        // Task 283: a refused array is wiped (its strings are not in a `Map` yet).
        let mut a = Json::Arr(Vec::new());
        if self.array_items(&mut a, depth).is_some() {
            Some(a)
        } else {
            a.zeroize();
            None
        }
    }

    fn array_items(&mut self, out: &mut Json, depth: usize) -> Option<()> {
        let Json::Arr(a) = out else {
            return None;
        };
        self.ws();
        if self.eat("]") {
            return Some(());
        }
        loop {
            self.ws();
            a.push(self.value(depth + 1)?);
            self.ws();
            if self.eat("]") {
                return Some(());
            }
            if !self.eat(",") {
                return None;
            }
        }
    }

    fn digits(&mut self) -> usize {
        let start = self.i;
        while matches!(self.s.get(self.i), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        self.i - start
    }

    /// `-?(0|[1-9]\d*)(\.\d+)?([eE][-+]?\d+)?`.
    fn number(&mut self) -> Option<Json> {
        let start = self.i;
        self.eat("-");
        if self.eat("0") {
        } else if matches!(self.s.get(self.i), Some(b'1'..=b'9')) {
            self.digits();
        } else {
            return None;
        }
        let mut is_int = true;
        let save = self.i;
        if self.eat(".") {
            if self.digits() == 0 {
                self.i = save; // Python: "1." is the number 1 followed by extra data.
            } else {
                is_int = false;
            }
        }
        let save = self.i;
        if matches!(self.s.get(self.i), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.s.get(self.i), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if self.digits() == 0 {
                self.i = save;
            } else {
                is_int = false;
            }
        }
        let text = std::str::from_utf8(&self.s[start..self.i]).ok()?;
        if is_int && let Ok(i) = text.parse::<i64>() {
            return Some(Json::Int(i));
        }
        text.parse::<f64>().ok().map(Json::Float)
    }

    fn hex4(&mut self) -> Option<u32> {
        let h = self.s.get(self.i..self.i + 4)?;
        if !h.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        self.i += 4;
        u32::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()
    }

    /// The raw length of the string body that starts at `self.i` (up to the closing quote or the
    /// end of the text). The decoded string is never longer: an escape decodes to at most as many
    /// bytes as it takes (`\uXXXX`: 6 -> at most 3; a surrogate pair: 12 -> 4).
    fn raw_string_len(&self) -> usize {
        let mut j = self.i;
        while let Some(&c) = self.s.get(j) {
            match c {
                b'"' => break,
                b'\\' => j += 2,
                _ => j += 1,
            }
        }
        j.min(self.s.len()) - self.i
    }

    /// Task 283: the string is reserved once ([`Parser::raw_string_len`]), so it never grows (a
    /// growth would free the old buffer with a part of the password unwiped); a refused string
    /// is wiped (`Zeroizing`).
    fn string(&mut self) -> Option<String> {
        self.i += 1;
        let mut out = Zeroizing::new(String::with_capacity(self.raw_string_len()));
        loop {
            let start = self.i;
            while let Some(&c) = self.s.get(self.i) {
                if c == b'"' || c == b'\\' || c < 0x20 {
                    break;
                }
                self.i += 1;
            }
            out.push_str(std::str::from_utf8(&self.s[start..self.i]).ok()?);
            match *self.s.get(self.i)? {
                b'"' => {
                    self.i += 1;
                    return Some(std::mem::take(&mut *out));
                }
                b'\\' => {
                    self.i += 1;
                    let e = *self.s.get(self.i)?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let u = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&u) && self.eat("\\u") {
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return None;
                                }
                                0x10000 + ((u - 0xD800) << 10) + (lo - 0xDC00)
                            } else {
                                u
                            };
                            out.push(char::from_u32(cp)?);
                        }
                        _ => return None,
                    }
                }
                _ => return None, // a raw control character
            }
        }
    }
}
