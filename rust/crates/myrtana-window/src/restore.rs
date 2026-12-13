//! Task 255: pure logic of the restore screen (the node from its 12 words). No window, no
//! channel.
//!
//! Texts: `crypto\v2\ui_mnemonic.py` (line numbers in the docs of each item) and
//! `tools\myrtana_app.py` (the entry button). The words and the password go into no error text,
//! no `Debug` and no journal.
//!
//! Task 283 (SEC-02): the intermediate texts of the words are `Zeroizing` buffers reserved once;
//! [`wipe_text`] wipes by `zeroize` (volatile writes over the whole capacity).

use myrtana_ipc::{ClientError, Json, Map};
use zeroize::{Zeroize, Zeroizing};

/// `ui_mnemonic.MNEMONIC_WORDS` (ui_mnemonic.py:26).
pub const RESTORE_WORDS: usize = 12;

/// `myrtana_app.BUTTON_RESTORE` (tools\myrtana_app.py:112): the entry button of the choice screen.
pub const RESTORE_ENTRY_BUTTON: &str = "Restore node\u{2026}";
/// `ui_mnemonic.RESTORE_TITLE` (ui_mnemonic.py:36).
pub const RESTORE_TITLE: &str = "Restore node";
/// `ui_mnemonic.RESTORE_WORDS_LABEL` (ui_mnemonic.py:37).
pub const RESTORE_WORDS_LABEL: &str = "Recovery phrase (12 words separated by spaces):";
/// `ui_mnemonic.RESTORE_PASSWORD_LABEL` (ui_mnemonic.py:38).
pub const RESTORE_PASSWORD_LABEL: &str = "New password:";
/// `ui_mnemonic.RESTORE_BUTTON` (ui_mnemonic.py:39).
pub const RESTORE_BUTTON: &str = "Restore";
/// `ui_mnemonic.RESTORE_BUSY` (ui_mnemonic.py:40).
pub const RESTORE_BUSY: &str = "Restoring\u{2026} Please wait.";
/// `ui_mnemonic.RESTORE_DONE` (ui_mnemonic.py:41).
pub const RESTORE_DONE: &str = "Node restored.";

/// `ui_mnemonic.ERR_EMPTY` (ui_mnemonic.py:43).
pub const RESTORE_ERR_EMPTY: &str = "Enter the 12 words of the recovery phrase.";
/// `ui_mnemonic.ERR_WORD_COUNT` (ui_mnemonic.py:44).
pub const RESTORE_ERR_WORD_COUNT: &str = "The recovery phrase must have exactly 12 words.";
/// `ui_mnemonic.ERR_WORD_CHARS` (ui_mnemonic.py:45).
pub const RESTORE_ERR_WORD_CHARS: &str = "Recovery phrase words may contain only Latin letters.";
/// `ui_mnemonic.ERR_PASSWORD_EMPTY` (ui_mnemonic.py:46); differs from `ui_node.ERR_PASSWORD_EMPTY`.
pub const RESTORE_ERR_PASSWORD_EMPTY: &str = "Enter a password.";
/// `ui_mnemonic.ERR_UNKNOWN` (ui_mnemonic.py:64).
pub const RESTORE_ERR_UNKNOWN: &str = "Could not restore the node.";

/// Python `str.split()` whitespace: `char::is_whitespace` and the separators U+001C..U+001F.
fn is_py_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// `ui_mnemonic._split_words` (ui_mnemonic.py:92; core_entry.py:1052): NFKD, lower case, split
/// by the Python whitespace (R54).
///
/// Task 283: NFKD and lower case go into `Zeroizing` buffers. The NFKD text is reserved once
/// (its length counted first), so it never grows; `to_lowercase` reserves the length of its
/// input and grows only for a character whose lower case is longer (never for the Latin words
/// of a phrase). The words are slices of that buffer, not copies.
fn lowered(text: &str) -> Zeroizing<String> {
    use unicode_normalization::UnicodeNormalization;
    let len: usize = text.nfkd().map(char::len_utf8).sum();
    let mut nfkd = Zeroizing::new(String::with_capacity(len));
    nfkd.extend(text.nfkd());
    Zeroizing::new(nfkd.to_lowercase())
}

/// The words of [`lowered`] text.
fn split_words(lower: &str) -> Vec<&str> {
    lower.split(is_py_space).filter(|w| !w.is_empty()).collect()
}

/// `ui_mnemonic.validate_restore_input` (ui_mnemonic.py:96): 12 words of Latin letters `a`..`z`.
/// The bip39 words and the checksum are checked by the core (`BAD_MNEMONIC`).
pub fn validate_restore_input(text: &str) -> Result<(), &'static str> {
    if text.trim_matches(is_py_space).is_empty() {
        return Err(RESTORE_ERR_EMPTY);
    }
    let lower = lowered(text);
    let words = split_words(&lower);
    if words.len() != RESTORE_WORDS {
        return Err(RESTORE_ERR_WORD_COUNT);
    }
    if !words
        .iter()
        .all(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase()))
    {
        return Err(RESTORE_ERR_WORD_CHARS);
    }
    Ok(())
}

/// `ui_mnemonic.normalize_restore_input` (ui_mnemonic.py:111): "word word ..." (lower case,
/// single spaces, NFKD). Without a check.
///
/// Task 283: the result is reserved once (no growth, no freed copy); the caller keeps it in
/// `Zeroizing` (the window: `Request::Restore`).
pub fn normalize_restore_input(text: &str) -> String {
    let lower = lowered(text);
    let words = split_words(&lower);
    let len = words.iter().map(|w| w.len()).sum::<usize>() + words.len().saturating_sub(1);
    let mut out = Zeroizing::new(String::with_capacity(len));
    for (i, w) in words.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(w);
    }
    std::mem::take(&mut *out)
}

/// `ui_mnemonic.restore_error_text` (ui_mnemonic.py:133), the table `_RESTORE_ERROR_TEXTS`
/// (ui_mnemonic.py:50-63); an unknown code gives `ERR_UNKNOWN` (ui_mnemonic.py:64).
pub fn restore_error_text(code: &str) -> &'static str {
    match code {
        "BAD_MNEMONIC" => "Invalid recovery phrase: check the words and their order.",
        // `ui_texts.PASSWORD_TOO_SHORT_TEXT` = `password_policy.REJECT_TEXT` (password_policy.py:14).
        "PASSWORD_POLICY" => "The password must be at least 12 characters long.",
        "NODE_ALREADY_OPEN" => "The node is already open. Close it before restoring.",
        "STORE_EXISTS" => {
            "The node store already exists. Restore creates a new store and does not overwrite an existing one."
        }
        "STORAGE_ERROR" => "Could not create the node store.",
        "TOR_START_FAILED" => "Could not start Tor. The node is not open.",
        // `ui_texts.NEEDS_MNEMONIC_TEXT` (ui_texts.py:31).
        "NODE_NEEDS_MNEMONIC" => "Sign-in with the recovery phrase is required.",
        "FORBIDDEN_ROLE" => "This command is available only to the Myrtana window.",
        "BAD_ARG" => "Invalid request data.",
        "NOT_CONNECTED" => "No connection to the core.",
        "INTERNAL" => "Internal core error.",
        _ => RESTORE_ERR_UNKNOWN,
    }
}

/// `ui_mnemonic.do_restore` before the call (ui_mnemonic.py:156-160): the `mnemonic` argument
/// of `restore_node` (normalized), or the error text (no core call).
pub fn prepare_restore(text: &str, password: &str) -> Result<String, &'static str> {
    validate_restore_input(text)?;
    if password.is_empty() {
        return Err(RESTORE_ERR_PASSWORD_EMPTY);
    }
    Ok(normalize_restore_input(text))
}

/// `ui_mnemonic.do_restore` after the call (ui_mnemonic.py:161-165): any reply is
/// `RESTORE_DONE` (the core answers `{}`); a failure is the text by the code
/// (`ui_mnemonic._error_code`, ui_mnemonic.py:148: an error without a code is `INTERNAL`).
pub fn parse_restore_reply(reply: &Result<Map, ClientError>) -> Result<&'static str, String> {
    match reply {
        Ok(_) => Ok(RESTORE_DONE),
        Err(e) => Err(restore_error_text(e.code().unwrap_or("INTERNAL")).to_owned()),
    }
}

/// Task 263: `ui_node.ERR_FOLDER_HAS_NODE` (ui_node.py:83-84), the refusal of a folder that
/// already holds `keys.sqlite` — the same text for a new node and for the restored one
/// (`ui_node_select.create_choice`, ui_node_select.py:191-202; `myrtana_app.py:1019`).
pub const RESTORE_ERR_FOLDER_HAS_NODE: &str =
    "This folder already contains a node store. Choose another folder or open that node.";

/// Task 263: the chosen folder of the restored node before the call (as
/// `ui_node_select.create_choice`): `<folder>/keys.sqlite` exists — `RESTORE_ERR_FOLDER_HAS_NODE`
/// (no core call, the store is not touched). An empty folder is accepted: the core then uses its
/// own store path. The path goes into no text.
pub fn restore_folder_check(folder: &str) -> Result<(), &'static str> {
    let f = folder.trim();
    if f.is_empty() {
        return Ok(());
    }
    if std::path::Path::new(f)
        .join(crate::STORE_FILE_NAME)
        .exists()
    {
        return Err(RESTORE_ERR_FOLDER_HAS_NODE);
    }
    Ok(())
}

/// Task 263: the arguments of `restore_node`: `password`, `mnemonic` and, when a folder is
/// chosen, `store_path` (the folder, as for `create_node`). Without a folder the core uses its own
/// store path.
pub fn restore_args(password: String, mnemonic: String, folder: Option<String>) -> Map {
    let mut args = Map::new();
    args.insert("password", Json::from(password));
    args.insert("mnemonic", Json::from(mnemonic));
    if let Some(f) = folder {
        args.insert("store_path", Json::from(f));
    }
    args
}

/// Task 279 (owner's decision): the message shown once after a successful `restore_node`.
/// Not from the Python reference (`ui_mnemonic.py` has no such text; `run_mnemonic_ui.py:57`
/// `MSG_RESTORED` is a console line) — a deviation, R-number to be assigned by Milten.
pub const RESTORE_CONTACTS_HINT: &str = "Your node is restored. Contacts are not recovered from the recovery phrase: add each contact again with its card.";
/// Task 279: the button that closes `RESTORE_CONTACTS_HINT` (same deviation).
pub const RESTORE_HINT_OK: &str = "OK";

/// Task 279: how the node became open in the window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenedBy {
    /// `open_node` with the password.
    Opened,
    /// `create_node`.
    Created,
    /// `restore_node` with the recovery phrase.
    Restored,
}

/// Task 279: whether `RESTORE_CONTACTS_HINT` is shown. It is set only by a successful restore
/// and dropped by "OK", by closing the node or by any other entry.
#[derive(Debug, Default)]
pub struct RestoreHint {
    shown: bool,
}

impl RestoreHint {
    /// A node became open: the hint is shown only after a restore.
    pub fn on_entry(&mut self, entry: OpenedBy) {
        self.shown = entry == OpenedBy::Restored;
    }

    /// "OK" or the node is closed: the hint is gone.
    pub fn dismiss(&mut self) {
        self.shown = false;
    }

    pub fn visible(&self) -> bool {
        self.shown
    }

    /// The text to show, if any.
    pub fn text(&self) -> Option<&'static str> {
        self.shown.then_some(RESTORE_CONTACTS_HINT)
    }
}

/// Overwrites the bytes of a secret field in place, then empties it (no new allocation).
///
/// Task 283 (SEC-02): the write is `zeroize` (volatile writes and a compiler fence: the
/// optimizer cannot drop them as dead stores) over the whole capacity of the buffer, not only
/// its length; the buffer (and its capacity) is kept.
pub fn wipe_text(s: &mut String) {
    s.zeroize();
}

/// Task 283: zeros over the text of `s` in place (the same volatile writes as [`wipe_text`]); the
/// length and the buffer are kept (the zero bytes are valid UTF-8). [`wipe_text`] also empties.
pub fn zero_text_in_place(s: &mut String) {
    s.as_mut_str().zeroize();
}

/// Task 283: the reserved size (bytes) of a secret input field (the password, its repeat, the
/// words). The field edits within this buffer and does not reallocate (a reallocation would free
/// the old buffer, with the typed text in it, unwiped) unless a longer text is typed.
pub const SECRET_FIELD_CAPACITY: usize = 1024;

/// Task 283: an empty secret field reserved with [`SECRET_FIELD_CAPACITY`], wiped on drop.
pub fn secret_field() -> Zeroizing<String> {
    Zeroizing::new(String::with_capacity(SECRET_FIELD_CAPACITY))
}

/// Task 283: the text of a secret field for a request: an exact copy in `Zeroizing`; the field is
/// wiped in place by [`wipe_text`] and keeps its reserved buffer (`std::mem::take` would hand the
/// buffer away and leave the field to reallocate as the next text is typed).
pub fn take_secret(field: &mut String) -> Zeroizing<String> {
    let out = Zeroizing::new(String::from(field.as_str()));
    wipe_text(field);
    out
}
