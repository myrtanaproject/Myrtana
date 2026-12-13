//! Structural check of `create_schema` against the reference dump of the Python
//! `storage.py` schema (`tests/data/schema_v2_structure.json`).
//!
//! The structure is compared (tables, columns, types, notnull, defaults, pk, WITHOUT ROWID,
//! indexes, foreign keys), not the DDL text. The `sql` text is compared only after collapsing
//! whitespace, in a separate test.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use myrtana_store::{StoreError, create_schema};
use rusqlite::{Connection, OpenFlags, types::ValueRef};

const REFERENCE: &str = include_str!("data/schema_v2_structure.json");

// ---------------------------------------------------------------- minimal JSON value + parser

#[derive(Debug, Clone, PartialEq)]
enum Val {
    Null,
    Bool(bool),
    Num(i64),
    Str(String),
    Arr(Vec<Val>),
    Obj(BTreeMap<String, Val>),
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8) {
        self.ws();
        assert_eq!(
            self.s[self.i], c,
            "JSON: expected {:?} at {}",
            c as char, self.i
        );
        self.i += 1;
    }

    fn lit(&mut self, word: &str) {
        assert!(
            self.s[self.i..].starts_with(word.as_bytes()),
            "JSON: bad literal at {}",
            self.i
        );
        self.i += word.len();
    }

    fn value(&mut self) -> Val {
        self.ws();
        match self.s[self.i] {
            b'n' => {
                self.lit("null");
                Val::Null
            }
            b't' => {
                self.lit("true");
                Val::Bool(true)
            }
            b'f' => {
                self.lit("false");
                Val::Bool(false)
            }
            b'"' => Val::Str(self.string()),
            b'[' => {
                self.i += 1;
                let mut v = Vec::new();
                loop {
                    self.ws();
                    if self.s[self.i] == b']' {
                        self.i += 1;
                        return Val::Arr(v);
                    }
                    if !v.is_empty() {
                        self.eat(b',');
                    }
                    v.push(self.value());
                }
            }
            b'{' => {
                self.i += 1;
                let mut m = BTreeMap::new();
                loop {
                    self.ws();
                    if self.s[self.i] == b'}' {
                        self.i += 1;
                        return Val::Obj(m);
                    }
                    if !m.is_empty() {
                        self.eat(b',');
                        self.ws();
                    }
                    let k = self.string();
                    self.eat(b':');
                    let v = self.value();
                    m.insert(k, v);
                }
            }
            _ => {
                let st = self.i;
                while self.i < self.s.len()
                    && (self.s[self.i] == b'-' || self.s[self.i].is_ascii_digit())
                {
                    self.i += 1;
                }
                Val::Num(
                    std::str::from_utf8(&self.s[st..self.i])
                        .unwrap()
                        .parse()
                        .expect("JSON: integer"),
                )
            }
        }
    }

    fn string(&mut self) -> String {
        assert_eq!(self.s[self.i], b'"');
        self.i += 1;
        let mut out = Vec::new();
        loop {
            let c = self.s[self.i];
            self.i += 1;
            match c {
                b'"' => return String::from_utf8(out).expect("JSON: utf-8"),
                b'\\' => {
                    let e = self.s[self.i];
                    self.i += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'"' | b'\\' | b'/' => out.push(e),
                        b'u' => {
                            let h = std::str::from_utf8(&self.s[self.i..self.i + 4]).unwrap();
                            self.i += 4;
                            let ch = char::from_u32(u32::from_str_radix(h, 16).unwrap())
                                .expect("JSON: surrogate");
                            let mut b = [0u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut b).as_bytes());
                        }
                        _ => panic!("JSON: bad escape"),
                    }
                }
                _ => out.push(c),
            }
        }
    }
}

fn parse(s: &str) -> Val {
    let mut p = Parser {
        s: s.as_bytes(),
        i: 0,
    };
    let v = p.value();
    p.ws();
    assert_eq!(p.i, s.len(), "JSON: trailing data");
    v
}

// ---------------------------------------------------------------- structure dump

fn obj(pairs: Vec<(&str, Val)>) -> Val {
    Val::Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn text(v: ValueRef<'_>) -> Val {
    match v {
        ValueRef::Null => Val::Null,
        ValueRef::Integer(i) => Val::Num(i),
        ValueRef::Text(t) => Val::Str(String::from_utf8(t.to_vec()).unwrap()),
        other => panic!("unexpected pragma value {other:?}"),
    }
}

fn norm(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Rows of a query as `Vec<Vec<Val>>` (`ncols` columns each).
fn rows(c: &Connection, sql: &str, ncols: usize) -> Vec<Vec<Val>> {
    let mut st = c.prepare(sql).unwrap();
    let mut q = st.query([]).unwrap();
    let mut out = Vec::new();
    while let Some(r) = q.next().unwrap() {
        out.push((0..ncols).map(|i| text(r.get_ref(i).unwrap())).collect());
    }
    out
}

fn s(v: &Val) -> &str {
    match v {
        Val::Str(x) => x,
        other => panic!("not a string: {other:?}"),
    }
}

/// Builds the same structure as `gen.py` (the generator of the reference JSON) from a database.
/// With `with_sql` the whitespace-normalised `sql` of each object is included.
fn dump(c: &Connection, with_sql: bool) -> Val {
    let objects = rows(
        c,
        "SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name",
        4,
    )
    .into_iter()
    .map(|r| {
        let sql = match (&r[3], with_sql) {
            (Val::Str(x), true) => Val::Str(norm(x)),
            _ => Val::Null,
        };
        obj(vec![
            ("type", r[0].clone()),
            ("name", r[1].clone()),
            ("tbl_name", r[2].clone()),
            ("sql_normalized", sql),
        ])
    })
    .collect();

    let mut tables = BTreeMap::new();
    for t in rows(c, "PRAGMA table_list", 6) {
        let (name, typ) = (s(&t[1]).to_string(), s(&t[2]));
        if typ != "table" || name.starts_with("sqlite_") {
            continue;
        }
        let Val::Num(wr) = t[4] else { panic!("wr") };
        let Val::Num(strict) = t[5] else {
            panic!("strict")
        };
        let columns = rows(c, &format!("PRAGMA table_info(\"{name}\")"), 6)
            .into_iter()
            .map(|r| {
                obj(vec![
                    ("cid", r[0].clone()),
                    ("name", r[1].clone()),
                    ("type", r[2].clone()),
                    ("notnull", r[3].clone()),
                    ("dflt_value", r[4].clone()),
                    ("pk", r[5].clone()),
                ])
            })
            .collect();
        let mut idx: Vec<(String, Val)> = rows(c, &format!("PRAGMA index_list(\"{name}\")"), 5)
            .into_iter()
            .map(|r| {
                let iname = s(&r[1]).to_string();
                let cols = rows(c, &format!("PRAGMA index_info(\"{iname}\")"), 3)
                    .into_iter()
                    .map(|k| {
                        obj(vec![
                            ("seqno", k[0].clone()),
                            ("cid", k[1].clone()),
                            ("name", k[2].clone()),
                        ])
                    })
                    .collect();
                let v = obj(vec![
                    ("name", r[1].clone()),
                    ("unique", r[2].clone()),
                    ("origin", r[3].clone()),
                    ("partial", r[4].clone()),
                    ("columns", Val::Arr(cols)),
                ]);
                (iname, v)
            })
            .collect();
        idx.sort_by(|a, b| a.0.cmp(&b.0));
        let fks = rows(c, &format!("PRAGMA foreign_key_list(\"{name}\")"), 8)
            .into_iter()
            .map(|r| {
                obj(vec![
                    ("id", r[0].clone()),
                    ("seq", r[1].clone()),
                    ("table", r[2].clone()),
                    ("from_", r[3].clone()),
                    ("to", r[4].clone()),
                    ("on_update", r[5].clone()),
                    ("on_delete", r[6].clone()),
                    ("match", r[7].clone()),
                ])
            })
            .collect();
        tables.insert(
            name,
            obj(vec![
                ("without_rowid", Val::Bool(wr != 0)),
                ("strict", Val::Bool(strict != 0)),
                ("columns", Val::Arr(columns)),
                ("indexes", Val::Arr(idx.into_iter().map(|x| x.1).collect())),
                ("foreign_keys", Val::Arr(fks)),
            ]),
        );
    }

    let mut st = c
        .prepare("SELECT name,value FROM meta ORDER BY name")
        .unwrap();
    let mut q = st.query([]).unwrap();
    let mut meta_rows = Vec::new();
    while let Some(r) = q.next().unwrap() {
        let name: String = r.get(0).unwrap();
        let (hex, ty) = match r.get_ref(1).unwrap() {
            ValueRef::Blob(b) => (
                b.iter().map(|x| format!("{x:02x}")).collect::<String>(),
                "bytes",
            ),
            other => panic!("meta value is not a BLOB: {other:?}"),
        };
        meta_rows.push(Val::Arr(vec![
            Val::Str(name),
            Val::Str(hex),
            Val::Str(ty.into()),
        ]));
    }

    obj(vec![
        ("format", Val::Str("keys.sqlite v2 structure".into())),
        ("objects", Val::Arr(objects)),
        ("tables", Val::Obj(tables)),
        ("meta_rows", Val::Arr(meta_rows)),
    ])
}

// ---------------------------------------------------------------- temp dir

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "myrtana-store-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        // removes the database, its `-journal` and anything left over
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn open_ro(p: &Path) -> Connection {
    Connection::open_with_flags(
        p,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .unwrap()
}

fn created(tag: &str) -> (TempDir, PathBuf) {
    let dir = TempDir::new(tag);
    let db = dir.path().join("keys.sqlite");
    create_schema(&db).unwrap();
    (dir, db)
}

// ---------------------------------------------------------------- tests

#[test]
fn structure_matches_python_reference() {
    let (_dir, db) = created("structure");
    let conn = open_ro(&db);
    let mut got = dump(&conn, false);
    let mut want = parse(REFERENCE);
    // DDL text is compared in `ddl_text_matches_modulo_whitespace`; here only the structure.
    for v in [&mut got, &mut want] {
        let Val::Obj(m) = v else { unreachable!() };
        let Some(Val::Arr(objs)) = m.get_mut("objects") else {
            unreachable!()
        };
        for o in objs {
            let Val::Obj(o) = o else { unreachable!() };
            o.insert("sql_normalized".into(), Val::Null);
        }
    }
    let Val::Obj(w) = &want else { unreachable!() };
    let Some(Val::Obj(tables)) = w.get("tables") else {
        unreachable!()
    };
    assert_eq!(tables.len(), 16);
    for t in tables.values() {
        let Val::Obj(t) = t else { unreachable!() };
        assert!(matches!(t.get("strict"), Some(Val::Bool(false))));
    }
    assert_eq!(got, want);
}

#[test]
fn sixteen_tables_and_the_index() {
    let (_dir, db) = created("tables");
    let conn = open_ro(&db);
    let expected = [
        "alice_pool",
        "bob_cooldown",
        "contacts",
        "epoch_keys",
        "err_throttle",
        "messages",
        "meta",
        "msg_id_cache",
        "nonce_cache",
        "outbound_pending",
        "pending_hard_reset",
        "pending_requests",
        "prekeys",
        "rejected_contacts",
        "send_queue",
        "time_floor",
    ];
    let names: Vec<String> = rows(
        &conn,
        "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name",
        1,
    )
    .iter()
    .map(|r| s(&r[0]).to_string())
    .collect();
    assert_eq!(names, expected);
    let idx: Vec<String> = rows(
        &conn,
        "SELECT name FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_autoindex_%'",
        1,
    )
    .iter()
    .map(|r| s(&r[0]).to_string())
    .collect();
    assert_eq!(idx, ["messages_by_contact_ts"]);
}

#[test]
fn meta_has_only_format_version_blob_02() {
    let (_dir, db) = created("meta");
    let conn = open_ro(&db);
    let n: i64 = conn
        .query_row("SELECT COUNT(*) FROM meta", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 1);
    let (name, value, ty): (String, Vec<u8>, String) = conn
        .query_row("SELECT name, value, typeof(value) FROM meta", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .unwrap();
    assert_eq!(name, "format_version");
    assert_eq!(ty, "blob");
    assert_eq!(value, [0x02]);
}

#[test]
fn ddl_text_matches_modulo_whitespace() {
    let (_dir, db) = created("ddl");
    let conn = open_ro(&db);
    assert_eq!(dump(&conn, true), parse(REFERENCE));
}

#[test]
fn existing_path_is_already_exists() {
    let dir = TempDir::new("exists");
    let db = dir.path().join("keys.sqlite");
    fs::write(&db, b"not a database").unwrap();
    let err = create_schema(&db).unwrap_err();
    assert!(matches!(err, StoreError::AlreadyExists), "{err:?}");
    assert_eq!(err.to_string(), "storage file already exists");
    assert_eq!(
        fs::read(&db).unwrap(),
        b"not a database",
        "existing file must not be touched"
    );

    // a second call on a real, just-created storage fails the same way
    let (_d2, db2) = created("exists2");
    let err = create_schema(&db2).unwrap_err();
    assert!(matches!(err, StoreError::AlreadyExists), "{err:?}");
    assert!(err.to_string().contains("storage file already exists"));
}

#[test]
fn no_temporary_files_left() {
    let (dir, _db) = created("tmpfiles");
    let names: Vec<String> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(!names.iter().any(|n| n.contains(".tmp-")), "{names:?}");
    assert_eq!(names, ["keys.sqlite"], "no `-journal` either");
}
