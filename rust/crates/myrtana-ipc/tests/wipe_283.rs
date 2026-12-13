//! Task 283 (SEC-01): the password and the mnemonic in the channel values are wiped.
//!
//! - a `Json` string and a `Map` are wiped in their own buffer (`zeroize`: the same pointer and
//!   capacity, nothing left in it), arrays and objects recursively;
//! - the parser reserves a string once (no growth, so no freed partial copies);
//! - the protocol bytes are unchanged: a client call and a dispatcher reply produce the same
//!   JSON as before.
//!
//! The values are fictitious and never printed: the asserts compare only lengths, pointers and
//! texts.

use std::sync::{Arc, Mutex};

use myrtana_ipc::{
    ClientError, CoreClientConnection, Dispatcher, Handler, IpcError, Json, LocalConnection, Map,
    decode, encode,
};
use zeroize::Zeroize;

/// A fictitious password (not of any node).
const PW: &str = "fictitious-password-283";
/// Twelve fictitious words (not a bip39 phrase).
const WORDS: &str = "aa bb cc dd ee ff gg hh ii jj kk ll";

#[test]
fn json_string_wiped_in_its_own_buffer() {
    let mut j = Json::Str(PW.to_owned());
    let (ptr, cap) = match &j {
        Json::Str(s) => (s.as_ptr(), s.capacity()),
        _ => unreachable!(),
    };
    j.zeroize();
    match &j {
        Json::Str(s) => {
            assert!(s.is_empty());
            assert_eq!(s.as_ptr(), ptr, "the same buffer, not a new one");
            assert_eq!(
                s.capacity(),
                cap,
                "the whole capacity is kept (and was wiped)"
            );
        }
        _ => panic!("a string stays a string"),
    }
}

#[test]
fn nested_values_wiped() {
    let mut inner = Map::new();
    inner.insert("mnemonic", Json::from(WORDS));
    let mut j = Json::Arr(vec![
        Json::from(PW),
        Json::Obj(inner),
        Json::Int(7),
        Json::Bool(true),
    ]);
    j.zeroize();
    assert_eq!(j, Json::Arr(Vec::new()));

    let mut scalar = Json::Int(42);
    scalar.zeroize();
    assert_eq!(scalar, Json::Null);
}

#[test]
fn map_wiped_and_emptied() {
    let mut m = Map::new();
    m.insert("password", Json::from(PW));
    m.insert("mnemonic", Json::from(WORDS));
    m.zeroize();
    assert!(m.is_empty());
    assert!(m.get("password").is_none());
}

#[test]
fn map_insert_replaces_value() {
    // The replaced value is wiped; the map keeps the key position (dict semantics).
    let mut m = Map::new();
    m.insert("password", Json::from(PW));
    m.insert("cmd", Json::from("open_node"));
    m.insert("password", Json::from("other-fictitious"));
    assert_eq!(m.keys().collect::<Vec<_>>(), ["password", "cmd"]);
    assert_eq!(
        m.get("password").and_then(Json::as_str),
        Some("other-fictitious")
    );
}

#[test]
fn parser_reserves_each_string_once() {
    // Escapes decode to fewer bytes than they take: the reserve (the raw length) is enough.
    let raw_body = "p\\u00e9-\\ud83d\\ude00-\\n-\\\"-x".to_owned() + PW;
    let text = format!("{{\"password\":\"{raw_body}\"}}");
    let m = decode(text.as_bytes()).expect("an object");
    let s = m.get("password").and_then(Json::as_str).expect("a string");
    assert_eq!(s, format!("p\u{e9}-\u{1f600}-\n-\"-x{PW}"));
    // No growth: one allocation of the raw length (a growing `String` doubles past it).
    let parsed = Json::parse(&format!("\"{raw_body}\"")).expect("a string");
    let Json::Str(direct) = parsed else {
        unreachable!()
    };
    assert!(direct.capacity() >= direct.len());
    assert!(
        direct.capacity() <= raw_body.len(),
        "reserved once with the raw length"
    );
}

#[test]
fn refused_values_are_still_refused() {
    // Behaviour unchanged: a cut string, a cut array, a non-object.
    assert!(Json::parse("\"abc").is_none());
    assert!(Json::parse("[\"abc\", ").is_none());
    assert!(Json::parse("[\"a\" \"b\"]").is_none());
    assert!(decode(b"[\"fictitious\"]").is_err());
    assert!(decode(b"\"fictitious\"").is_err());
}

#[test]
fn writer_output_unchanged() {
    // The writer grows by a wiping copy; the text is the same as `json.dumps`.
    let long = "\u{fc}".repeat(300) + PW;
    let mut m = Map::new();
    m.insert("password", Json::from(long.as_str()));
    m.insert("n", Json::Int(-3));
    m.insert("f", Json::Float(1.0));
    m.insert("a", Json::Arr(vec![Json::Null, Json::Bool(false)]));
    let out = Json::Obj(m).write();
    assert_eq!(
        out,
        format!("{{\"password\":\"{long}\",\"n\":-3,\"f\":1.0,\"a\":[null,false]}}")
    );
    assert_eq!(Json::parse(&out).map(|j| j.write()), Some(out.clone()));
}

/// An in-memory connection: records what is sent, answers with `reply`.
struct Mock {
    sent: Mutex<Vec<Vec<u8>>>,
    reply: Vec<u8>,
}

impl LocalConnection for Mock {
    fn recv_bytes(&self) -> Result<Vec<u8>, IpcError> {
        Ok(self.reply.clone())
    }

    fn send_bytes(&self, data: &[u8]) -> Result<(), IpcError> {
        self.sent.lock().expect("lock").push(data.to_vec());
        Ok(())
    }

    fn peer_sid(&self) -> Option<String> {
        None
    }

    fn close(&self) {}
}

#[test]
fn client_call_bytes_unchanged() {
    let reply = format!("{{\"ok\":true,\"mnemonic\":\"{WORDS}\",\"warning\":\"w\"}}");
    let mock = Arc::new(Mock {
        sent: Mutex::new(Vec::new()),
        reply: reply.into_bytes(),
    });
    let conn = CoreClientConnection::from_arc(mock.clone());
    let mut args = Map::new();
    args.insert("password", Json::from(PW));
    let r = conn.call("create_node", args).expect("ok");
    assert_eq!(r.get("mnemonic").and_then(Json::as_str), Some(WORDS));
    let sent = mock.sent.lock().expect("lock");
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0],
        format!("{{\"password\":\"{PW}\",\"cmd\":\"create_node\"}}").into_bytes()
    );
}

#[test]
fn client_core_error_unchanged() {
    let mock = Arc::new(Mock {
        sent: Mutex::new(Vec::new()),
        reply: b"{\"ok\":false,\"code\":\"WRONG_PASSWORD\"}".to_vec(),
    });
    let conn = CoreClientConnection::from_arc(mock);
    let mut args = Map::new();
    args.insert("password", Json::from(PW));
    let e = conn.call("open_node", args).expect_err("a core error");
    assert!(matches!(e, ClientError::Core(_)));
    assert_eq!(e.code(), Some("WRONG_PASSWORD"));
}

#[test]
fn dispatcher_reply_unchanged() {
    // The handler gets the password by value and answers with the mnemonic, as `create_node`.
    let seen = Arc::new(Mutex::new(false));
    let seen2 = Arc::clone(&seen);
    let h: Handler = Box::new(move |_peer, mut a| {
        let pw = a.remove("password");
        *seen2.lock().expect("lock") = pw.as_ref().and_then(Json::as_str) == Some(PW);
        let mut out = Map::new();
        out.insert("mnemonic", Json::from(WORDS));
        Ok(out)
    });
    let d = Dispatcher::new([("create_node".to_owned(), h)]);
    let mut req = Map::new();
    req.insert("cmd", Json::from("create_node"));
    req.insert("password", Json::from(PW));
    let data = encode(&req).expect("encode");
    let out = d.handle(&data, None);
    assert!(*seen.lock().expect("lock"));
    assert_eq!(
        out,
        format!("{{\"ok\":true,\"mnemonic\":\"{WORDS}\"}}").into_bytes()
    );
}
