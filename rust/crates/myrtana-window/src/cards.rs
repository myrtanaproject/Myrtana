//! Task 253: pure logic of "Add contact" (the card import) and of the TOFU request. No window,
//! no channel.
//!
//! Texts: `ui_chat.py` (line numbers in the docs of each item) and `ui_node_select.py`. The text
//! of a card, the token, the safety number and the name go into no error text and no journal.

use myrtana_ipc::{ClientError, Json, Map};

use crate::chats::{CHAT_ERR_BAD_REPLY, ChatReplyError, client_error_text};

/// `ui_chat.NAME_MAX_CHARS` (ui_chat.py:168): the store takes a name of 1..64 characters.
pub const NAME_MAX_CHARS: usize = 64;
/// `ui_chat.ADD_CONTACT_BUTTON` (ui_chat.py:171).
pub const ADD_CONTACT_BUTTON: &str = "Add contact";
/// `ui_chat.ADD_CONTACT_TITLE` (ui_chat.py:172).
pub const ADD_CONTACT_TITLE: &str = "Add contact";
/// `ui_chat.CARD_LABEL` (ui_chat.py:173).
pub const CARD_LABEL: &str = "Contact card (paste it here):";
/// `ui_chat.CHECK_CARD_BUTTON` (ui_chat.py:174).
pub const CHECK_CARD_BUTTON: &str = "Check card";
/// `ui_chat.SAFETY_LABEL` (ui_chat.py:175).
pub const SAFETY_LABEL: &str = "Safety number (compare it with your contact):";
/// `ui_chat.NAME_LABEL` (ui_chat.py:176).
pub const NAME_LABEL: &str = "Name";
/// `ui_chat.CONFIRM_BUTTON` (ui_chat.py:177).
pub const CONFIRM_BUTTON: &str = "Confirm";
/// `ui_chat.MSG_OPEN_NODE_FIRST` (ui_chat.py:179).
pub const MSG_OPEN_NODE_FIRST: &str = "Open a node first.";
/// `ui_chat.MSG_CARD_CHECKED` (ui_chat.py:180-181).
pub const MSG_CARD_CHECKED: &str =
    "Compare the safety number with your contact, enter a name and press Confirm.";
/// `ui_chat.MSG_CONTACT_ADDED` (ui_chat.py:182).
pub const MSG_CONTACT_ADDED: &str = "Contact added.";
/// Task 305: the contact was removed before and is added again (the same card).
pub const MSG_CARD_REMOVED: &str = "This contact was removed before. Compare the safety number, enter the name again and press Confirm.";
/// Task 305: the removed contact is shown again.
pub const MSG_CONTACT_RESTORED: &str = "Contact added again (it was removed before).";
/// `ui_chat.ERR_CARD_EMPTY` (ui_chat.py:183).
pub const ERR_CARD_EMPTY: &str = "Paste the contact card.";
/// `ui_chat.ERR_CARD_NOT_RECOGNIZED` (ui_chat.py:184).
pub const ERR_CARD_NOT_RECOGNIZED: &str = "Card not recognized";
/// `ui_chat.ERR_CONTACT_EXISTS` (ui_chat.py:185).
pub const ERR_CONTACT_EXISTS: &str = "Contact already exists";
/// `ui_chat.ERR_CHECK_AGAIN` (ui_chat.py:186).
pub const ERR_CHECK_AGAIN: &str = "Check the card again";
/// `ui_chat.ERR_NO_TOKEN` (ui_chat.py:187).
pub const ERR_NO_TOKEN: &str = "Check the card first.";
/// `ui_chat.ERR_NAME_LENGTH` (ui_chat.py:188), with `NAME_MAX_CHARS` = 64.
pub const ERR_NAME_LENGTH: &str = "The name must be 1 to 64 characters.";
/// `ui_chat.ERR_OWN_CARD` (ui_chat.py:189).
pub const ERR_OWN_CARD: &str = "This is your own card.";
/// `ui_chat.ERR_IMPORT_QUEUE_FULL` (ui_chat.py:190).
pub const ERR_IMPORT_QUEUE_FULL: &str = "Too many cards are being checked. Try again later.";
/// `ui_node_select.MSG_NODE_CLOSED` (ui_node_select.py:95): the status after `close_node`.
pub const MSG_NODE_CLOSED: &str = "Node closed. You can remove the drive now.";

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `ui_chat._CARD_ERROR_TEXTS` (ui_chat.py:192) by the code, else `ui_chat.exc_error_text`
/// (`card_error_text`, ui_chat.py:723). Only the code is used.
pub fn card_error_text(e: &ClientError) -> &'static str {
    match e.code() {
        Some("BAD_ARG") => ERR_CARD_NOT_RECOGNIZED,
        Some("NODE_NOT_OPEN") => MSG_OPEN_NODE_FIRST,
        Some("CONTACT_EXISTS" | "PIN_MISMATCH") => ERR_CONTACT_EXISTS,
        Some("TOKEN_EXPIRED") => ERR_CHECK_AGAIN,
        Some("OWN_CARD") => ERR_OWN_CARD,
        Some("QUEUE_FULL") => ERR_IMPORT_QUEUE_FULL,
        _ => client_error_text(e),
    }
}

/// `ui_chat.check_card` before the call (ui_chat.py:746-749): the card without the outer
/// whitespace, or `ERR_CARD_EMPTY` (no core call).
pub fn prepare_card_text(card: &str) -> Result<String, &'static str> {
    let card = card.trim();
    if card.is_empty() {
        return Err(ERR_CARD_EMPTY);
    }
    Ok(card.to_owned())
}

/// The result of a successful `card_import_prepare`. No `Debug`: neither the token nor the
/// safety number is printed.
#[derive(Clone, PartialEq, Eq)]
pub struct CardCheck {
    /// 32 hex.
    pub token: String,
    /// The safety number as the core formatted it.
    pub safety_number: String,
    /// Task 305: the contact was hidden by «Remove» before (`was_removed` of the reply).
    pub was_removed: bool,
}

/// `ui_chat.check_card` after the call (ui_chat.py:750-760): `{"token": 32 hex,
/// "safety_number": non-blank}`, else `ERR_BAD_REPLY`; a failure gives `card_error_text`.
pub fn parse_card_prepare(reply: &Result<Map, ClientError>) -> Result<CardCheck, String> {
    let m = match reply {
        Ok(m) => m,
        Err(e) => return Err(card_error_text(e).to_owned()),
    };
    let token = m.get("token").and_then(Json::as_str);
    let shown = m.get("safety_number").and_then(Json::as_str);
    match (token, shown) {
        (Some(t), Some(s)) if is_hex(t, 32) && !s.trim().is_empty() => Ok(CardCheck {
            token: t.to_owned(),
            safety_number: s.to_owned(),
            was_removed: m
                .get("was_removed")
                .map(|v| matches!(v, Json::Bool(true)))
                .unwrap_or(false),
        }),
        _ => Err(CHAT_ERR_BAD_REPLY.to_owned()),
    }
}

/// `ui_chat.validate_contact_name` (ui_chat.py:732): 1..`NAME_MAX_CHARS` characters after the
/// outer whitespace is removed.
pub fn validate_contact_name(name: &str) -> Result<(), &'static str> {
    let n = name.trim().chars().count();
    if (1..=NAME_MAX_CHARS).contains(&n) {
        Ok(())
    } else {
        Err(ERR_NAME_LENGTH)
    }
}

/// A refusal of `confirm_card` (the text, and whether the token is kept).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmRefused {
    pub text: String,
    pub keep_token: bool,
}

/// `ui_chat.confirm_card` before the call (ui_chat.py:768-772): the arguments of
/// `card_import_confirm` (`token`, `display_name` without the outer whitespace). No token —
/// `ERR_NO_TOKEN` (the token is not kept); a bad name — `ERR_NAME_LENGTH` (kept).
pub fn prepare_confirm(
    token: Option<&str>,
    name: &str,
) -> Result<(String, String), ConfirmRefused> {
    let Some(token) = token.filter(|t| is_hex(t, 32)) else {
        return Err(ConfirmRefused {
            text: ERR_NO_TOKEN.to_owned(),
            keep_token: false,
        });
    };
    if let Err(t) = validate_contact_name(name) {
        return Err(ConfirmRefused {
            text: t.to_owned(),
            keep_token: true,
        });
    }
    Ok((token.to_owned(), name.trim().to_owned()))
}

/// `ui_chat.confirm_card` after the call (ui_chat.py:773-779): `{"added": true}` gives
/// `MSG_CONTACT_ADDED`; a failure gives `card_error_text`, the token kept only for
/// `NODE_NOT_OPEN`; any other reply is `ERR_BAD_REPLY`.
pub fn parse_card_confirm(
    reply: &Result<Map, ClientError>,
) -> Result<&'static str, ConfirmRefused> {
    match reply {
        Err(e) => Err(ConfirmRefused {
            text: card_error_text(e).to_owned(),
            keep_token: e.code() == Some("NODE_NOT_OPEN"),
        }),
        Ok(m) if matches!(m.get("added"), Some(Json::Bool(true))) => Ok(MSG_CONTACT_ADDED),
        Ok(_) => Err(ConfirmRefused {
            text: CHAT_ERR_BAD_REPLY.to_owned(),
            keep_token: false,
        }),
    }
}

/// A TOFU request of `tofu_pending`. No `Debug`: the safety number is not printed.
#[derive(Clone, PartialEq, Eq)]
pub struct TofuRequest {
    pub id: String,
    pub safety_number: String,
    pub fingerprint: String,
}

/// `tofu_pending` (`core_entry.TofuQueue.pending`, core_entry.py:284): `{"request": null}` —
/// `None`; `{"request": {"id", "safety_number", "fingerprint"}}` (all strings, `id` 32 hex) —
/// the request; anything else is invalid.
pub fn parse_tofu_pending(reply: &Map) -> Result<Option<TofuRequest>, ChatReplyError> {
    match reply.get("request") {
        Some(Json::Null) => Ok(None),
        Some(Json::Obj(o)) => {
            let s = |k: &str| o.get(k).and_then(Json::as_str).map(str::to_owned);
            match (s("id"), s("safety_number"), s("fingerprint")) {
                (Some(id), Some(safety_number), Some(fingerprint)) if is_hex(&id, 32) => {
                    Ok(Some(TofuRequest {
                        id,
                        safety_number,
                        fingerprint,
                    }))
                }
                _ => Err(ChatReplyError),
            }
        }
        _ => Err(ChatReplyError),
    }
}

/// `tofu_answer` (`core_entry._tofu_answer`, core_entry.py:2051): `{"accepted": bool}`.
pub fn parse_tofu_answer(reply: &Map) -> Result<bool, ChatReplyError> {
    match reply.get("accepted") {
        Some(Json::Bool(b)) => Ok(*b),
        _ => Err(ChatReplyError),
    }
}

/// Task 253b: the title of the TOFU request dialog, `ui_chat.REQUESTS_TITLE` (ui_chat.py:127).
/// English by the owner's decision (R51): the mockup has the request screen only in Russian.
pub const TOFU_TITLE: &str = "Contact requests";
/// Task 253b: the accept button of the TOFU request dialog (the `accept` button of the request
/// card of the mockup); the English text is the owner's (R51).
pub const TOFU_ACCEPT_BUTTON: &str = "Accept";
/// Task 253b: the reject button of the TOFU request dialog (the `decline` button of the request
/// card of the mockup); the English text is the owner's (R51).
pub const TOFU_REJECT_BUTTON: &str = "Reject";

/// How many shown request ids are remembered (the oldest is forgotten first).
const TOFU_SEEN_MAX: usize = 64;

/// Task 253b: the TOFU request dialog of the window. A request is shown once (by its `id`);
/// while one is shown, the polled requests are ignored. No `Debug`: the safety number is not
/// printed.
#[derive(Default)]
pub struct TofuDialog {
    current: Option<TofuRequest>,
    seen: Vec<String>,
    busy: bool,
}

impl TofuDialog {
    /// A reply of `tofu_pending`: a request not shown before is shown (`true`); `None`, a
    /// request already shown, or a dialog already open - nothing (`false`).
    pub fn offer(&mut self, request: Option<TofuRequest>) -> bool {
        let Some(r) = request else {
            return false;
        };
        if self.current.is_some() || self.seen.contains(&r.id) {
            return false;
        }
        if self.seen.len() >= TOFU_SEEN_MAX {
            self.seen.remove(0);
        }
        self.seen.push(r.id.clone());
        self.current = Some(r);
        true
    }

    /// The shown request.
    pub fn current(&self) -> Option<&TofuRequest> {
        self.current.as_ref()
    }

    /// The answer is in flight: the buttons wait.
    pub fn busy(&self) -> bool {
        self.busy
    }

    /// A button pressed: the arguments of `tofu_answer` (`id`, `accept`); `None` when no
    /// request is shown or an answer is already in flight.
    pub fn answer(&mut self, accept: bool) -> Option<(String, bool)> {
        if self.busy {
            return None;
        }
        let id = self.current.as_ref()?.id.clone();
        self.busy = true;
        Some((id, accept))
    }

    /// The reply of `tofu_answer` came: the dialog is closed. `delivered` is `false` when the
    /// reply was not parsed (a channel failure): the id is forgotten, so that a request still
    /// pending in the core is shown again by a later poll.
    pub fn finish(&mut self, delivered: bool) {
        if let Some(r) = self.current.take()
            && !delivered
        {
            self.seen.retain(|id| *id != r.id);
        }
        self.busy = false;
    }

    /// The node is closed: no dialog, nothing remembered.
    pub fn clear(&mut self) {
        self.current = None;
        self.seen.clear();
        self.busy = false;
    }
}

/// The result of `close_node` (`core_entry._close_node`, core_entry.py:1144, the reply `{}`):
/// `Ok(MSG_NODE_CLOSED)` (the status of `ui_node_select._close_node`, ui_node_select.py:800) or
/// the text of `close_error_text`.
pub fn close_status(reply: &Result<Map, ClientError>) -> Result<&'static str, String> {
    crate::parse_close_reply(reply).map(|()| MSG_NODE_CLOSED)
}
