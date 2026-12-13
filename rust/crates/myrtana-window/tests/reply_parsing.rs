use myrtana_ipc::{ClientError, CoreError, Json, Map};
use myrtana_window::{parse_contacts, parse_open_reply};

fn contact(name: &str) -> Json {
    let mut m = Map::new();
    m.insert("ik", Json::from("00".to_owned()));
    m.insert("name", Json::from(name.to_owned()));
    m.insert("added_at_ms", Json::Int(1));
    Json::Obj(m)
}

#[test]
fn contacts_names_in_order() {
    let mut r = Map::new();
    r.insert("contacts", Json::Arr(vec![contact("a"), contact("b")]));
    assert_eq!(parse_contacts(&r), Ok(vec!["a".to_owned(), "b".to_owned()]));
}

#[test]
fn contacts_empty_list() {
    let mut r = Map::new();
    r.insert("contacts", Json::Arr(vec![]));
    assert_eq!(parse_contacts(&r), Ok(vec![]));
}

#[test]
fn contacts_bad_replies() {
    assert!(parse_contacts(&Map::new()).is_err());
    let mut r = Map::new();
    r.insert("contacts", Json::Arr(vec![Json::Int(1)]));
    assert!(parse_contacts(&r).is_err());
    let mut r = Map::new();
    r.insert("contacts", Json::Arr(vec![Json::Obj(Map::new())]));
    assert!(parse_contacts(&r).is_err());
}

#[test]
fn open_ok() {
    assert_eq!(parse_open_reply(&Ok(Map::new())), Ok(()));
}

#[test]
fn open_errors() {
    let e = |c: &str| Err(ClientError::Core(CoreError::new(c)));
    assert_eq!(
        parse_open_reply(&e("WRONG_PASSWORD")),
        Err("Wrong password.".to_owned())
    );
    assert_eq!(
        parse_open_reply(&e("SOMETHING_NEW")),
        Err("Could not open the node.".to_owned())
    );
    assert_eq!(
        parse_open_reply(&Err(ClientError::Busy)),
        Err("No connection to the core.".to_owned())
    );
}
