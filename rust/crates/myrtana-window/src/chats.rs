//! Task 244 (step 2): pure logic of the chats screen. No window, no channel.
//!
//! Texts: `ui_chat.py` (line numbers in the docs of each item) and `ui_texts.py` (through the
//! core commands `queue_state` and `send`). The text of a message is only held by the screen; it
//! goes into no error text and no journal.

use std::collections::HashMap;

use myrtana_ipc::{ClientError, Json, Map};

/// `ui_chat.CHAT_TITLE` (ui_chat.py:113).
pub const CHAT_TITLE: &str = "Chat";
/// `ui_chat.NO_VALUE` (ui_chat.py:101).
pub const NO_VALUE: &str = "\u{2014}";
/// `ui_chat.TEXT_UNAVAILABLE` (ui_chat.py:122).
pub const TEXT_UNAVAILABLE: &str = "[Text unavailable]";
/// `ui_chat.META_SEP` (ui_chat.py:123).
pub const META_SEP: &str = " \u{b7} ";
/// `ui_chat.ERR_TEXT_EMPTY` (ui_chat.py:133).
pub const ERR_TEXT_EMPTY: &str = "Enter the message text.";
/// `ui_chat.ERR_TEXT_ENCODING` (ui_chat.py:135); kept for completeness of the checks.
pub const ERR_TEXT_ENCODING: &str = "The text contains invalid characters.";
/// `ui_chat.CHAT_ERR_BAD_REPLY` (ui_chat.py:138).
pub const CHAT_ERR_BAD_REPLY: &str = "The core returned an invalid reply.";
/// `ui_chat.ERR_SEND_BAD_REPLY` (ui_chat.py:139-140).
pub const ERR_SEND_BAD_REPLY: &str = "The core returned an invalid reply to send. The text is kept in the field; check the message list before retrying.";
/// `ui_chat.ERR_NO_CONTACT` (ui_chat.py:141).
pub const ERR_NO_CONTACT: &str = "No contact selected.";
/// `ui_chat.ERR_UNKNOWN` (ui_chat.py:142).
pub const ERR_UNKNOWN: &str = "Unknown core error.";
/// `ui_chat.ERR_EXCHANGE` (ui_chat.py:143).
pub const ERR_EXCHANGE: &str = "Communication with the core failed.";
/// `ui_chat.SCREEN_MAX_TEXT_BYTES` (ui_chat.py:72).
pub const SCREEN_MAX_TEXT_BYTES: usize = 4096;
/// `ui_chat.CORE_SEND_MAX_TEXT_BYTES` (ui_chat.py:76).
pub const CORE_SEND_MAX_TEXT_BYTES: usize = 3556;
/// `ui_chat.MESSAGES_PAGE` (ui_chat.py:77): the last 100 messages.
pub const MESSAGES_PAGE: i64 = 100;

/// Task 266 (R58): the author of an own message in the line above its text (no Python text).
pub const YOU_AUTHOR: &str = "You";
/// Task 266 (R58): the button of the open conversation that deletes its history.
pub const DELETE_CHAT_BUTTON: &str = "Delete chat";
/// Task 266 (R58): the title of the confirmation of "Delete chat".
pub const DELETE_CHAT_TITLE: &str = "Delete chat?";
/// Task 266 (R58): the confirming button of "Delete chat".
pub const DELETE_CHAT_CONFIRM: &str = "Delete";
/// Task 266 (R58): the status after the history was deleted.
pub const DELETE_CHAT_DONE: &str = "Chat history deleted.";
/// Task 266 (R62): the button on a contact of the list that removes the contact.
pub const REMOVE_CONTACT_BUTTON: &str = "Remove";
/// Task 266 (R62): the title of the confirmation of the contact removal.
pub const REMOVE_CONTACT_TITLE: &str = "Remove contact?";
/// Task 266 (R62): the confirming (red) button of the contact removal.
pub const REMOVE_CONTACT_CONFIRM: &str = "Remove";
/// Task 266 (R62): the status after `remove_contact` answered `{"removed": true}`.
pub const REMOVE_CONTACT_DONE: &str = "Contact removed.";
/// Task 266 (R62): `remove_contact` answered `NOT_IN_CONTACTS`.
pub const REMOVE_CONTACT_GONE: &str = "This contact is no longer in your contacts.";
/// Task 266 (R60, the layout `ui\myrtana-desktop-concept.html`, `.compose`): the least height of
/// the frame of the message line (the field and the send button inside it), in points.
pub const CHAT_INPUT_HEIGHT: f32 = 56.0;
/// Task 266 (R60, the layout, `.send`): the send button is a round blue button with an arrow,
/// `SEND_BUTTON_SIZE` x `SEND_BUTTON_SIZE` points, without a text (`ui_chat.SEND_BUTTON` "Send",
/// ui_chat.py:115, is not shown, by the owner's decision).
pub const SEND_BUTTON_SIZE: f32 = 39.0;
/// Task 266: the narrowest message field; the send button is never narrowed.
pub const CHAT_INPUT_MIN_WIDTH: f32 = 60.0;

/// A reply of the core of the wrong kind. It has no text of its own: the screen shows
/// `CHAT_ERR_BAD_REPLY`, or nothing for the background polling.
#[derive(Debug, PartialEq, Eq)]
pub struct ChatReplyError;

/// A contact of `contacts_list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactRow {
    /// 64 hex, lower case.
    pub ik: String,
    /// The name shown in the list: the name if not blank, else the short IK
    /// (`ui_chat.contact_label`, ui_chat.py:282).
    pub label: String,
}

/// A row of `messages_list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageRow {
    /// 32 hex, lower case.
    pub msg_id: String,
    /// `true` for `OUT`.
    pub own: bool,
    /// `SENT`, `DELIVERED` or `RECEIVED`.
    pub status: String,
    pub ts_ms: i64,
}

/// One bubble of the conversation (`ui_chat.layout_bubbles`, ui_chat.py:514).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatItem {
    pub msg_id: String,
    pub own: bool,
    /// The text, or `TEXT_UNAVAILABLE` while it is not fetched.
    pub text: String,
    pub has_text: bool,
    /// The caption under the bubble (`ui_chat.meta_text`): time, then the status of an own message.
    pub meta: String,
    /// Task 266: the line above the text, "author · time" ([`author_line`]).
    pub header: String,
    /// Task 266: the status of an own message (`Sent`, `Delivered`); empty for an incoming one.
    pub status: String,
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `ui_chat.short_ik` (ui_chat.py:275): the first 8 and the last 8 hex characters.
pub fn short_ik(ik: &str) -> String {
    if !is_hex(ik, 64) {
        return NO_VALUE.to_owned();
    }
    let ik = ik.to_ascii_lowercase();
    format!("{}\u{2026}{}", &ik[..8], &ik[56..])
}

/// `contacts_list` -> rows in the order of the core (`ui_chat.load_contacts_from_core`,
/// ui_chat.py:454). A broken item or a repeated IK makes the reply invalid; an empty list is
/// an empty result.
pub fn parse_contact_rows(reply: &Map) -> Result<Vec<ContactRow>, ChatReplyError> {
    let Some(Json::Arr(items)) = reply.get("contacts") else {
        return Err(ChatReplyError);
    };
    let mut rows: Vec<ContactRow> = Vec::new();
    for item in items {
        let o = item.as_obj().ok_or(ChatReplyError)?;
        let ik = o.get("ik").and_then(Json::as_str).ok_or(ChatReplyError)?;
        let name = o.get("name").and_then(Json::as_str).ok_or(ChatReplyError)?;
        match o.get("added_at_ms") {
            Some(Json::Int(t)) if *t >= 0 => {}
            _ => return Err(ChatReplyError),
        }
        if !is_hex(ik, 64) {
            return Err(ChatReplyError);
        }
        let ik = ik.to_ascii_lowercase();
        if rows.iter().any(|r| r.ik == ik) {
            return Err(ChatReplyError);
        }
        let label = if name.trim().is_empty() {
            short_ik(&ik)
        } else {
            name.trim().to_owned()
        };
        rows.push(ContactRow { ik, label });
    }
    Ok(rows)
}

/// `messages_list` -> rows in the order of the core, newest first (`ui_chat.parse_messages_reply`,
/// ui_chat.py:405): a direction `IN` takes only `RECEIVED`, `OUT` takes `SENT` or `DELIVERED`.
pub fn parse_messages(reply: &Map) -> Result<Vec<MessageRow>, ChatReplyError> {
    let Some(Json::Arr(items)) = reply.get("messages") else {
        return Err(ChatReplyError);
    };
    items
        .iter()
        .map(|item| {
            let o = item.as_obj().ok_or(ChatReplyError)?;
            let msg_id = o
                .get("msg_id")
                .and_then(Json::as_str)
                .filter(|s| is_hex(s, 32))
                .ok_or(ChatReplyError)?;
            let direction = o
                .get("direction")
                .and_then(Json::as_str)
                .ok_or(ChatReplyError)?;
            let status = o
                .get("status")
                .and_then(Json::as_str)
                .ok_or(ChatReplyError)?;
            let ts_ms = match o.get("ts_ms") {
                Some(Json::Int(t)) if *t >= 0 => *t,
                _ => return Err(ChatReplyError),
            };
            let own = match (direction, status) {
                ("IN", "RECEIVED") => false,
                ("OUT", "SENT" | "DELIVERED") => true,
                _ => return Err(ChatReplyError),
            };
            Ok(MessageRow {
                msg_id: msg_id.to_ascii_lowercase(),
                own,
                status: status.to_owned(),
                ts_ms,
            })
        })
        .collect()
}

/// `message_get` -> the text (`{"text": str}`); anything else is `None`.
pub fn parse_message_text(reply: &Map) -> Option<String> {
    reply.get("text").and_then(Json::as_str).map(str::to_owned)
}

/// `queue` -> the pair (`WAITING_KEYS`, `EXPIRED`) of `{"counts": {...}}`.
pub fn parse_queue_counts(reply: &Map) -> Option<(i64, i64)> {
    let counts = reply.get("counts").and_then(Json::as_obj)?;
    let n = |k: &str| match counts.get(k) {
        Some(Json::Int(v)) if *v >= 0 => Some(*v),
        _ => None,
    };
    Some((n("WAITING_KEYS")?, n("EXPIRED")?))
}

/// `queue_state` -> the text of a queue status.
pub fn parse_queue_text(reply: &Map) -> Option<String> {
    parse_message_text(reply)
}

/// `ui_chat._STATUS_TEXTS` (ui_chat.py:210): `Received`, `Sent`, `Delivered`.
pub fn status_text(status: &str) -> &'static str {
    match status {
        "RECEIVED" => "Received",
        "SENT" => "Sent",
        "DELIVERED" => "Delivered",
        _ => NO_VALUE,
    }
}

/// `ui_chat.format_ts` (ui_chat.py:297): `DD.MM.YYYY HH:MM`. `offset_minutes` is the local
/// offset from UTC; the window passes 0 (see the deviation in the report: no safe local-time
/// source without a new crate or `unsafe`). A negative time is `NO_VALUE`.
pub fn format_ts(ts_ms: i64, offset_minutes: i64) -> String {
    if ts_ms < 0 {
        return NO_VALUE.to_owned();
    }
    let secs = ts_ms / 1000 + offset_minutes * 60;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Civil date from days since 1970-01-01 (H. Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{day:02}.{month:02}.{year:04} {:02}:{:02}",
        rem / 3600,
        rem % 3600 / 60
    )
}

/// The conversation, oldest first (`ui_chat.layout_bubbles`): `texts` is `{msg_id: text}` of
/// `message_get`; a message without a text gets `TEXT_UNAVAILABLE`. Only an own message shows its
/// status.
pub fn layout_items(
    messages: &[MessageRow],
    texts: &HashMap<String, String>,
    offset_minutes: i64,
) -> Vec<ChatItem> {
    layout_items_named(messages, texts, offset_minutes, NO_VALUE)
}

/// Task 266 (R58): the line above a message, "author · time": the author of an incoming message
/// is the name of the contact as in the list of contacts ([`ContactRow::label`]), of an own
/// message [`YOU_AUTHOR`]. A blank name gives [`NO_VALUE`].
pub fn author_line(own: bool, contact_name: &str, time: &str) -> String {
    let author = if own {
        YOU_AUTHOR
    } else if contact_name.trim().is_empty() {
        NO_VALUE
    } else {
        contact_name.trim()
    };
    format!("{author}{META_SEP}{time}")
}

/// Task 266: [`layout_items`] with the name of the contact for the [`ChatItem::header`] line.
pub fn layout_items_named(
    messages: &[MessageRow],
    texts: &HashMap<String, String>,
    offset_minutes: i64,
    contact_name: &str,
) -> Vec<ChatItem> {
    let mut sorted: Vec<&MessageRow> = messages.iter().collect();
    sorted.sort_by(|a, b| (a.ts_ms, &a.msg_id).cmp(&(b.ts_ms, &b.msg_id)));
    sorted
        .into_iter()
        .map(|m| {
            let time = format_ts(m.ts_ms, offset_minutes);
            let header = author_line(m.own, contact_name, &time);
            let status = if m.own {
                status_text(&m.status).to_owned()
            } else {
                String::new()
            };
            let meta = if m.own {
                format!("{time}{META_SEP}{status}")
            } else {
                time
            };
            let text = texts.get(&m.msg_id);
            ChatItem {
                msg_id: m.msg_id.clone(),
                own: m.own,
                text: text.cloned().unwrap_or_else(|| TEXT_UNAVAILABLE.to_owned()),
                has_text: text.is_some(),
                meta,
                header,
                status,
            }
        })
        .collect()
}

/// Task 266 (R58): the text of the confirmation of "Delete chat" for the contact `name` (the
/// name as in the list of contacts): the history is deleted from this device only, it cannot be
/// restored, the contact stays.
pub fn delete_chat_prompt(name: &str) -> String {
    let name = if name.trim().is_empty() {
        NO_VALUE
    } else {
        name.trim()
    };
    format!(
        "Delete the message history with {name} from this device? \
         It cannot be restored. The contact stays in your contacts."
    )
}

/// Task 266 (R58): the reply of `clear_messages`: `{"deleted": n >= 0}` — the status text
/// [`DELETE_CHAT_DONE`]; a core error — its text ([`client_error_text`]); any other reply —
/// [`CHAT_ERR_BAD_REPLY`].
pub fn parse_clear_reply(reply: &Result<Map, ClientError>) -> Result<&'static str, String> {
    match reply {
        Err(e) => Err(client_error_text(e).to_owned()),
        Ok(m) => match m.get("deleted") {
            Some(Json::Int(n)) if *n >= 0 => Ok(DELETE_CHAT_DONE),
            _ => Err(CHAT_ERR_BAD_REPLY.to_owned()),
        },
    }
}

/// Task 266 (R62): the text of the confirmation of the contact removal for the contact `name`
/// (the name as in the list of contacts): what is deleted (the contact record, the whole
/// conversation, the unsent messages and the keys of the contact), that it cannot be restored and
/// that nothing changes for the other side.
pub fn remove_contact_prompt(name: &str) -> String {
    let name = if name.trim().is_empty() {
        NO_VALUE
    } else {
        name.trim()
    };
    format!(
        "Remove {name} from your contacts? This deletes from this device the contact record, \
         the whole conversation with this contact, the unsent messages and the contact's keys. \
         It cannot be restored. Nothing changes for the other side: their conversation and \
         their contact entry stay."
    )
}

/// Task 266 (R62): the reply of `remove_contact`: `{"removed": true}` — the status text
/// [`REMOVE_CONTACT_DONE`]; `NOT_IN_CONTACTS` — [`REMOVE_CONTACT_GONE`]; another core error — its
/// text ([`client_error_text`]); any other reply — [`CHAT_ERR_BAD_REPLY`].
pub fn parse_remove_reply(reply: &Result<Map, ClientError>) -> Result<&'static str, String> {
    match reply {
        Err(e) if e.code() == Some("NOT_IN_CONTACTS") => Err(REMOVE_CONTACT_GONE.to_owned()),
        Err(e) => Err(client_error_text(e).to_owned()),
        Ok(m) => match m.get("removed") {
            Some(Json::Bool(true)) => Ok(REMOVE_CONTACT_DONE),
            _ => Err(CHAT_ERR_BAD_REPLY.to_owned()),
        },
    }
}

/// Task 266 (R60): the widths of the input line inside its frame: `(field, button)`. The button
/// is always [`SEND_BUTTON_SIZE`] wide, whatever the room; the field takes the rest (at least
/// [`CHAT_INPUT_MIN_WIDTH`]).
pub fn composer_widths(available: f32, spacing: f32) -> (f32, f32) {
    let button = SEND_BUTTON_SIZE;
    let field = (available - button - spacing.max(0.0)).max(CHAT_INPUT_MIN_WIDTH);
    (field, button)
}

/// The time of the last message of a contact for the list (`messages_list` with `limit` 1):
/// empty when there is no message.
pub fn last_time(messages: &[MessageRow], offset_minutes: i64) -> String {
    messages
        .first()
        .map(|m| format_ts(m.ts_ms, offset_minutes))
        .unwrap_or_default()
}

/// `ui_chat.validate_send_text` with `strip_trailing_blank` (ui_chat.py:366, 374): the text
/// without trailing whitespace, or the error text. An empty text is not sent.
pub fn prepare_send_text(text: &str) -> Result<String, String> {
    let text = text.trim_end();
    if text.trim().is_empty() {
        return Err(ERR_TEXT_EMPTY.to_owned());
    }
    if text.len() > SCREEN_MAX_TEXT_BYTES {
        return Err(format!(
            "The message is longer than {SCREEN_MAX_TEXT_BYTES} UTF-8 bytes (now {}).",
            text.len()
        ));
    }
    Ok(text.to_owned())
}

/// `ui_chat._ERROR_TEXTS` (ui_chat.py:145): the text by a core code; an unknown code gives
/// `ERR_UNKNOWN` (the code is not printed).
pub fn error_text(code: &str) -> &'static str {
    match code {
        "NOT_IN_CONTACTS" => "The contact is not in the address book. Add it using its card.",
        "NODE_NOT_OPEN" => "The node is closed. Open the node and try again.",
        "NOT_FOUND" => "Message not found.",
        "STORAGE_ERROR" => "Storage error: the record is damaged or unavailable.",
        "BAD_ARG" => "Invalid request data.",
        "FORBIDDEN_ROLE" => "This command is available only to the Myrtana window.",
        "TOR_START_FAILED" => "Could not start Tor. The node is closed.",
        "QUEUE_FULL" => "The send queue is full.",
        "NODE_BUSY" => "The node is busy. Try again later.",
        "BUSY" => "Sending in progress. Try again when it finishes.",
        "NOT_CONNECTED" => "No connection to the core.",
        "INTERNAL" => "Internal core error.",
        _ => ERR_UNKNOWN,
    }
}

/// `ui_chat.exc_error_text` (ui_chat.py:334): a core code gives its text, a channel failure
/// "no connection", a busy channel `BUSY`, anything else `ERR_EXCHANGE`.
pub fn client_error_text(e: &ClientError) -> &'static str {
    match e {
        ClientError::Core(_) => error_text(e.code().unwrap_or("INTERNAL")),
        ClientError::Channel(_) => error_text("NOT_CONNECTED"),
        ClientError::Busy => error_text("BUSY"),
        ClientError::BadReply(_) => ERR_EXCHANGE,
    }
}

/// `ui_chat._SEND_STATUS_TEXTS` (ui_chat.py:202): the text of the status of a `send` reply.
pub fn send_status_text(status: &str) -> Option<&'static str> {
    match status {
        "SENT" => Some("Sent."),
        "QUEUED_NO_KEYS" => {
            Some("Queued: waiting for the contact's keys. It will be sent automatically.")
        }
        "QUEUED_TERMINAL" => {
            Some("Queued: the contact is in a terminal state; a manual action is needed.")
        }
        "NETWORK_FAILURE" => Some("Queued: no connection to the contact; will retry later."),
        _ => None,
    }
}

/// The result of `send` (`ui_chat.do_send`, ui_chat.py:655): `Ok(text of the status)` — the
/// core took the message, the field is cleared; `Err(text)` — the text stays in the field.
/// `text_bytes` is the length of the sent text (only the number is used).
pub fn parse_send_reply(
    reply: &Result<Map, ClientError>,
    text_bytes: usize,
) -> Result<String, String> {
    match reply {
        Err(e) => {
            if e.code() == Some("BAD_ARG") && text_bytes > CORE_SEND_MAX_TEXT_BYTES {
                return Err(format!(
                    "The core accepts messages up to {CORE_SEND_MAX_TEXT_BYTES} UTF-8 bytes (now {text_bytes}). Shorten the text; it is kept in the field."
                ));
            }
            Err(client_error_text(e).to_owned())
        }
        Ok(m) => {
            let text = m
                .get("status")
                .and_then(Json::as_str)
                .and_then(send_status_text);
            let id_ok = m
                .get("msg_id")
                .and_then(Json::as_str)
                .is_some_and(|s| is_hex(s, 32));
            match (text, id_ok) {
                (Some(t), true) => Ok(t.to_owned()),
                _ => Err(ERR_SEND_BAD_REPLY.to_owned()),
            }
        }
    }
}
