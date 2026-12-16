//! Pure logic of the Myrtana window: parsing of the core replies. No window, no channel.
//!
//! Texts: `ui_node.py` (`node_error_text`, `_COMMON_ERROR_TEXTS`, `_OPEN_ERROR_TEXTS`); the
//! text of an error never contains the password or the channel name.

// Task 285 (SEC-13): `unsafe` only in `myrtana-memlock`.
#![forbid(unsafe_code)]

use myrtana_ipc::{ClientError, Json, Map};

mod autostart;
mod cards;
mod chats;
mod restore;
pub use autostart::*;
pub use cards::*;
pub use chats::*;
pub use restore::*;

/// `ui_node.ERR_OPEN_UNKNOWN`.
pub const ERR_OPEN_UNKNOWN: &str = "Could not open the node.";
/// `ui_node.OPEN_TITLE`.
pub const OPEN_TITLE: &str = "Open node";
/// `ui_node.PASSWORD_LABEL`.
pub const PASSWORD_LABEL: &str = "Password:";
/// `ui_node.OPEN_BUTTON`.
pub const OPEN_BUTTON: &str = "Open";
/// `ui_node.OPEN_BUSY`.
pub const OPEN_BUSY: &str = "Opening node\u{2026} Please wait.";
/// `ui_node.OPEN_DONE`.
pub const OPEN_DONE: &str = "Node opened.";
/// `ui_node.ERR_PASSWORD_EMPTY`.
pub const ERR_PASSWORD_EMPTY: &str = "Enter the password.";

/// `ui_chat.CONTACTS_TITLE` (ui_chat.py:97), deviation R47.
pub const CONTACTS_TITLE: &str = "Contacts";
/// The text of the close button of the node (ui_chat.py:1576, `text="Close"`), deviation R47.
pub const CLOSE_BUTTON: &str = "Close";

/// A broken `contacts_list` reply. It has no text: `ui_texts.py` and `ui_node.py` have none,
/// so the window shows nothing for it.
#[derive(Debug, PartialEq, Eq)]
pub struct ContactsReplyError;

/// `ui_node.node_error_text(code, "open")`, the common table (the codes that the window shows).
pub fn open_error_text(code: &str) -> &'static str {
    match code {
        "WRONG_PASSWORD" | "BAD_PASSWORD" => "Wrong password.",
        "NODE_ALREADY_OPEN" => "The node is already open.",
        "NODE_BUSY" => "The node is busy. Try again later.",
        "PASSWORD_POLICY" => "Password must be at least 12 characters.",
        "STORAGE_ERROR" => "Node store error.",
        "TOR_START_FAILED" => "Could not start Tor. The node is not open.",
        "NO_STORE_FILE" => "Node store not found. Create a node first.",
        "STORE_EXISTS" => "The node store already exists.",
        "NODE_NEEDS_MNEMONIC" => "Sign-in with the recovery phrase is required.",
        "FORBIDDEN_ROLE" => "This command is available only to the Myrtana window.",
        "BAD_ARG" => "Invalid request data.",
        "NOT_CONNECTED" => "No connection to the core.",
        "INTERNAL" => "Internal core error.",
        _ => ERR_OPEN_UNKNOWN,
    }
}

/// The result of `open_node`: `Ok(())` (the core answered `ok`) or the text for the screen.
/// The code of a channel failure is `NOT_CONNECTED`, as `ui_node.error_code`.
pub fn parse_open_reply(reply: &Result<Map, ClientError>) -> Result<(), String> {
    match reply {
        Ok(_) => Ok(()),
        Err(e) => {
            let code = match e {
                ClientError::Core(_) => e.code().unwrap_or("INTERNAL"),
                ClientError::Channel(_) | ClientError::Busy => "NOT_CONNECTED",
                ClientError::BadReply(_) => "INTERNAL",
            };
            Err(open_error_text(code).to_owned())
        }
    }
}

/// The names of `contacts_list` (`contacts`: an array of objects with `name`). An item without
/// a string `name` makes the reply invalid; no partial list is shown.
pub fn parse_contacts(reply: &Map) -> Result<Vec<String>, ContactsReplyError> {
    let Some(Json::Arr(items)) = reply.get("contacts") else {
        return Err(ContactsReplyError);
    };
    items
        .iter()
        .map(|item| {
            item.as_obj()
                .and_then(|o| o.get("name"))
                .and_then(Json::as_str)
                .map(str::to_owned)
                .ok_or(ContactsReplyError)
        })
        .collect()
}

/// The text of a `close_node` error: only the common table of `ui_node.py`
/// (`_COMMON_ERROR_TEXTS`). A code without a text there (for example `NODE_NOT_OPEN`) gives an
/// empty string: the screen shows nothing.
pub fn close_error_text(code: &str) -> &'static str {
    match code {
        "WRONG_PASSWORD" | "BAD_PASSWORD" => "Wrong password.",
        "NODE_ALREADY_OPEN" => "The node is already open.",
        "NODE_BUSY" => "The node is busy. Try again later.",
        "PASSWORD_POLICY" => "Password must be at least 12 characters.",
        "STORAGE_ERROR" => "Node store error.",
        "TOR_START_FAILED" => "Could not start Tor. The node is not open.",
        "NODE_NEEDS_MNEMONIC" => "Sign-in with the recovery phrase is required.",
        "FORBIDDEN_ROLE" => "This command is available only to the Myrtana window.",
        "BAD_ARG" => "Invalid request data.",
        "NOT_CONNECTED" => "No connection to the core.",
        "INTERNAL" => "Internal core error.",
        _ => "",
    }
}

/// The result of `close_node`: `Ok(())` (the core answered `ok`) or the text for the screen
/// (possibly empty).
pub fn parse_close_reply(reply: &Result<Map, ClientError>) -> Result<(), String> {
    match reply {
        Ok(_) => Ok(()),
        Err(e) => {
            let code = match e {
                ClientError::Core(_) => e.code().unwrap_or("INTERNAL"),
                ClientError::Channel(_) | ClientError::Busy => "NOT_CONNECTED",
                ClientError::BadReply(_) => "INTERNAL",
            };
            Err(close_error_text(code).to_owned())
        }
    }
}

/// `ui_node.CREATE_TITLE` (ui_node.py:74).
pub const CREATE_TITLE: &str = "Create node";
/// `ui_node.PASSWORD_AGAIN_LABEL` (ui_node.py:90).
pub const PASSWORD_AGAIN_LABEL: &str = "Repeat password:";
/// `ui_node.CREATE_BUTTON` (ui_node.py:91).
pub const CREATE_BUTTON: &str = "Create";
/// `ui_node.CREATE_HINT` (ui_node.py:93-94), with `MIN_PASSWORD_CHARS` = 12.
pub const CREATE_HINT: &str = "Password must be at least 12 characters. The store is created as a new file; an existing file is never overwritten.";
/// `ui_node.CREATE_BUSY` (ui_node.py:95).
pub const CREATE_BUSY: &str = "Creating node\u{2026} Please wait.";
/// `ui_node.CREATE_DONE` (ui_node.py:97).
pub const CREATE_DONE: &str = "Node created and opened.";
/// `ui_node.MNEMONIC_TITLE` (ui_node.py:100).
pub const MNEMONIC_TITLE: &str = "Node recovery phrase";
/// `ui_node.MNEMONIC_WARNING` (ui_node.py:101-102).
pub const MNEMONIC_WARNING: &str = "Write these 12 words down on paper. Anyone who has them can restore your node. Do not photograph, copy or store them on a computer.";
/// `ui_node.MNEMONIC_SHOWN_ONCE` (ui_node.py:103-104).
pub const MNEMONIC_SHOWN_ONCE: &str = "The recovery phrase is shown only once. Write the 12 words down in order. It cannot be shown again.";
/// `ui_node.MNEMONIC_SAVED_BUTTON` (ui_node.py:105).
pub const MNEMONIC_SAVED_BUTTON: &str = "I have saved it";
/// `ui_node.ERR_PASSWORD_AGAIN_EMPTY` (ui_node.py:117).
pub const ERR_PASSWORD_AGAIN_EMPTY: &str = "Repeat the password.";
/// `ui_node.ERR_PASSWORD_MISMATCH` (ui_node.py:118).
pub const ERR_PASSWORD_MISMATCH: &str = "Passwords do not match.";
/// `ui_node.ERR_PASSWORD_SHORT` (ui_node.py:119), `MIN_PASSWORD_CHARS` = 12.
pub const ERR_PASSWORD_SHORT: &str = "Password must be at least 12 characters.";
/// `ui_node.ERR_BAD_REPLY` (ui_node.py:120).
pub const ERR_BAD_REPLY: &str = "The core returned an invalid reply. No recovery phrase received.";
/// `ui_node.ERR_CREATE_UNKNOWN` (ui_node.py:121).
pub const ERR_CREATE_UNKNOWN: &str = "Could not create the node.";

/// The minimal password length in characters (`ui_node.MIN_PASSWORD_CHARS`).
pub const MIN_PASSWORD_CHARS: usize = 12;

/// `ui_node.validate_new_password`: not empty, the repeat not empty, equal, long enough. The
/// length is counted in `char`s (the core applies the NFC rule itself). The text never contains
/// the password.
pub fn validate_new_password(password: &str, again: &str) -> Result<(), &'static str> {
    if password.is_empty() {
        return Err(ERR_PASSWORD_EMPTY);
    }
    if again.is_empty() {
        return Err(ERR_PASSWORD_AGAIN_EMPTY);
    }
    if password != again {
        return Err(ERR_PASSWORD_MISMATCH);
    }
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(ERR_PASSWORD_SHORT);
    }
    Ok(())
}

/// `ui_node.node_error_text(code, "create")`: `_CREATE_ERROR_TEXTS`, then the common table.
pub fn create_error_text(code: &str) -> &'static str {
    match code {
        "STORE_EXISTS" => "The node store already exists. No new node was created.",
        "STORAGE_ERROR" => "Could not create the node store.",
        "WRONG_PASSWORD" | "BAD_PASSWORD" => "Wrong password.",
        "NODE_ALREADY_OPEN" => "The node is already open.",
        "NODE_BUSY" => "The node is busy. Try again later.",
        "PASSWORD_POLICY" => ERR_PASSWORD_SHORT,
        "TOR_START_FAILED" => "Could not start Tor. The node is not open.",
        "NODE_NEEDS_MNEMONIC" => "Sign-in with the recovery phrase is required.",
        "FORBIDDEN_ROLE" => "This command is available only to the Myrtana window.",
        "BAD_ARG" => "Invalid request data.",
        "NOT_CONNECTED" => "No connection to the core.",
        "INTERNAL" => "Internal core error.",
        _ => ERR_CREATE_UNKNOWN,
    }
}

/// The result of `create_node`: the mnemonic as 12 words (the core sends one string of words
/// separated by spaces) or the text for the screen. A reply without exactly 12 non-empty words
/// is `ERR_BAD_REPLY`. The words never go into a text or a log.
pub fn parse_create_reply(reply: &Result<Map, ClientError>) -> Result<Vec<String>, String> {
    match reply {
        Ok(m) => {
            let mut words: Vec<String> = m
                .get("mnemonic")
                .and_then(Json::as_str)
                .map(|s| s.split_whitespace().map(str::to_owned).collect())
                .unwrap_or_default();
            if words.len() == 12 {
                Ok(words)
            } else {
                // Task 283: refused words are wiped (the reply map wipes itself on drop).
                words.iter_mut().for_each(zeroize::Zeroize::zeroize);
                Err(ERR_BAD_REPLY.to_owned())
            }
        }
        Err(e) => {
            let code = match e {
                ClientError::Core(_) => e.code().unwrap_or("INTERNAL"),
                ClientError::Channel(_) | ClientError::Busy => "NOT_CONNECTED",
                ClientError::BadReply(_) => "INTERNAL",
            };
            Err(create_error_text(code).to_owned())
        }
    }
}

/// Task 283 (SEC-02): the text of the recovery phrase screen, built once: the lines `"N. word"`
/// separated by `'\n'`, in one `Zeroizing` buffer reserved to its exact size (the screen shows
/// its lines; nothing is formatted again in each frame). The words are wiped (`zeroize`).
pub fn mnemonic_text(words: &mut [String]) -> zeroize::Zeroizing<String> {
    let len: usize = words
        .iter()
        .enumerate()
        .map(|(i, w)| (i + 1).to_string().len() + 2 + w.len() + 1)
        .sum::<usize>()
        .saturating_sub(1);
    let mut out = zeroize::Zeroizing::new(String::with_capacity(len));
    for (i, w) in words.iter_mut().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(&(i + 1).to_string());
        out.push_str(". ");
        out.push_str(w);
        zeroize::Zeroize::zeroize(w);
    }
    out
}

// ------------------------------------------------------------------ task 234f: the node flow

/// `ui_node.CHOOSER_TITLE` (ui_node.py:69): the title of the node chooser window (kept as in Python).
pub const CHOOSER_TITLE: &str = "Myrtana node";
/// Task 298: the title of the program window (the title bar), English.
pub const WINDOW_TITLE: &str = "Myrtana";
/// `ui_node.CHOOSER_CREATE` (ui_node.py:71).
pub const CHOOSER_CREATE: &str = "Create node";
/// `ui_node.FOLDER_BUTTON` (ui_node.py:82): the folder button of the create screen.
pub const FOLDER_BUTTON: &str = "Choose folder\u{2026}";
/// "Browse…": the word of `node_list.LIST_DAMAGED` (node_list.py:62), used as the label of the
/// folder button of the node list (no button text with this word exists in Python).
pub const BROWSE_BUTTON: &str = "Browse\u{2026}";
/// `ui_chat.CANCEL_BUTTON` (ui_chat.py, "Cancel").
pub const CANCEL_BUTTON: &str = "Cancel";

pub use myrtana_store::node_list::{LIST_DAMAGED, LIST_SAVE_FAILED};
use myrtana_store::node_list::{
    NodeEntry, backfill_node_id, default_list_path_with, entry_for_path, folder_name, load_nodes,
    remove_entry, save_nodes, upsert,
};

/// The environment variable of the store path (`ui_node.STORE_PATH_ENV`).
pub const STORE_PATH_ENV: &str = "MYRTANA_STORE_PATH";
/// The name of the store file inside the folder of a node.
pub const STORE_FILE_NAME: &str = "keys.sqlite";

/// A row of the list on the node choice screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeRow {
    /// The name of the folder of the node (`NodeEntry::name`).
    pub name: String,
    /// The folder of the store: the value of the `store_path` argument.
    pub folder: String,
}

/// The folder that holds the store file at `store_file` (the parent of `keys.sqlite`).
pub fn folder_of_store_file(store_file: &str) -> String {
    std::path::Path::new(store_file)
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// The rows of the node choice screen from `nodes.json` (`load_nodes` of `myrtana-store`) and
/// the warning text (`LIST_DAMAGED`) if the file is damaged.
pub fn node_rows(list_path: &str) -> (Vec<NodeRow>, Option<&'static str>) {
    let (entries, warn) = load_nodes(list_path);
    let rows = entries
        .iter()
        .map(|e| NodeRow {
            name: e.name.clone(),
            folder: folder_of_store_file(&e.path),
        })
        .collect();
    (rows, warn)
}

/// The folder the program uses without a choice: the folder of `MYRTANA_STORE_PATH` if set,
/// else `<LOCALAPPDATA or ~>\Myrtana` (as `default_store_path` of the core, which adds
/// `keys.sqlite`). `env` reads a variable.
pub fn default_store_folder(env: impl Fn(&str) -> Option<String>) -> String {
    if let Some(p) = env(STORE_PATH_ENV).filter(|p| !p.is_empty()) {
        return folder_of_store_file(&p);
    }
    folder_of_store_file(&default_list_path_with(env))
}

/// Remembers the node in the list (`nodes.json`, `upsert` + `save_nodes`): the entry of
/// `<folder>/keys.sqlite` with the volume data and the number of the marker if there is one.
/// A failure gives `LIST_SAVE_FAILED`; no path goes into the text.
pub fn remember_node(
    list_path: &str,
    folder: &str,
    serial_fn: impl Fn(&str) -> Option<String>,
    type_fn: impl Fn(&str) -> u32,
) -> Result<(), &'static str> {
    let store_file = std::path::Path::new(folder)
        .join(STORE_FILE_NAME)
        .to_string_lossy()
        .into_owned();
    let (entries, _) = load_nodes(list_path);
    let mut entry: NodeEntry = entry_for_path(&store_file, None, serial_fn, type_fn);
    if let Some(filled) = backfill_node_id(&entry, None) {
        entry = filled;
    }
    let list = upsert(&entries, &entry, None);
    save_nodes(list_path, &list).map_err(|_| LIST_SAVE_FAILED)
}

/// The card of `own_card` (`{"card": text}`): the text as the core gave it, or `None` for a
/// reply without a non-empty string `card`. No text exists in Python for a broken reply.
pub fn parse_own_card(reply: &Map) -> Option<String> {
    reply
        .get("card")
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

// ------------------------------------------------------------------ task 234y: remove from list

/// `ui_node_select.BUTTON_REMOVE` (ui_node_select.py:78).
pub const REMOVE_BUTTON: &str = "Remove from list";
/// `ui_node_select.ASK_REMOVE_TITLE` (ui_node_select.py:79).
pub const REMOVE_TITLE: &str = "Remove from list";
/// `ui_node_select.MSG_REMOVED` (ui_node_select.py:81).
pub const REMOVED_DONE: &str = "Node removed from the list. Its files were not deleted.";

/// `ui_node_select.remove_prompt` (ui_node_select.py:263): `ASK_REMOVE` (ui_node_select.py:80,
/// `Remove node "%s" from the list? Its files are not deleted.`) with the name of the entry, or
/// the folder name when the name is empty.
pub fn remove_prompt(name: &str, store_path: &str) -> String {
    let name = if name.trim().is_empty() {
        folder_name(store_path)
    } else {
        name.to_owned()
    };
    format!("Remove node \"{name}\" from the list? Its files are not deleted.")
}

/// `ui_node_select.can_remove` (ui_node_select.py:250): the button is not available for the row
/// of the node open in this window, nor while the password window is open (`busy`).
pub fn can_remove(is_open_row: bool, busy: bool) -> bool {
    !is_open_row && !busy
}

/// `ui_node_select.forget` (ui_node_select.py:271): removes the entries whose store file lies in
/// `folder` from `nodes.json` and saves the list. Only the list is written; no node file is
/// touched. A damaged list is never overwritten; a folder that is not in the list changes
/// nothing. A failure gives `LIST_SAVE_FAILED` (no path in the text).
pub fn forget_node(list_path: &str, folder: &str) -> Result<(), &'static str> {
    let (entries, warn) = load_nodes(list_path);
    if warn.is_some() {
        return Err(LIST_SAVE_FAILED);
    }
    let mut list = entries.clone();
    for e in entries
        .iter()
        .filter(|e| folder_of_store_file(&e.path) == folder)
    {
        list = remove_entry(&list, &e.path);
    }
    if list.len() == entries.len() {
        return Ok(());
    }
    save_nodes(list_path, &list).map_err(|_| LIST_SAVE_FAILED)
}

/// Task 264: a window closed while a node is open sends `close_node` before it exits.
pub fn close_on_exit_needed(node_open: bool) -> bool {
    node_open
}

// ------------------------------------------------------------------ task 265: the profile item

/// The hint of the profile item of the strip. No such text exists in Python, deviation R57.
pub const PROFILE_TITLE: &str = "Profile";
/// `ui_card.CARD_TITLE` (ui_card.py:20): the title of the profile screen.
pub const CARD_TITLE: &str = "My contact card";
/// Task 301: the button that copies the own card to the clipboard (English).
pub const COPY_BUTTON: &str = "Copy";
/// Task 301: the message after the card is copied.
pub const COPIED_DONE: &str = "The contact card is copied to the clipboard.";
/// `ui_card.CARD_HINT` (ui_card.py:21-22): the caption of the own card.
pub const CARD_HINT: &str = "Give this card to your contact. It holds your node address and public key. Your contact checks the safety number when importing it.";

// ------------------------------------------------------------------ task 297: the About screen

/// The title of the About item and of its screen (English, as the other window texts).
pub const ABOUT_TITLE: &str = "About";
/// The version of the program: the version of the window package.
pub const ABOUT_VERSION: &str = env!("CARGO_PKG_VERSION");
/// The description of the program (one line).
pub const ABOUT_DESCRIPTION: &str = "A private messenger over Tor.";
/// The links of the About screen, opened only by a click: (caption, address).
pub const ABOUT_LINKS: [(&str, &str); 3] = [
    ("Website", "https://myrtanaproject.blogspot.com/"),
    ("Email", "mailto:myrtanaproject@gmail.com"),
    ("GitHub", "https://github.com/myrtanaproject/Myrtana"),
];
/// The limitations, stated plainly (English).
pub const ABOUT_LIMITS: [&str; 4] = [
    "Restoring from the recovery phrase does not restore messages or contacts.",
    "A message can wait for the recipient's keys before it is sent.",
    "The protection does not cover a device taken together with its password.",
    "No external security audit has been done.",
];
/// Task 299: the folder with the licence texts, next to the program executable.
pub const LICENSES_DIR_NAME: &str = "LICENSES";
/// Task 299: the line of the About screen that points to the licence folder (English).
pub const LICENSES_HINT: &str =
    "Third-party licenses are in the LICENSES folder next to the program.";
/// Task 299: the button that opens the licence folder in Explorer (only on a click).
pub const OPEN_FOLDER_BUTTON: &str = "Open folder";
/// Task 299 (owner's decision: AGPL-3.0): the licence line of the About screen (English).
pub const ABOUT_LICENSE_LINE: &str = "Licensed under AGPL-3.0";

/// Task 304: the Tor trademark lines (`docs`: trademark policy of The Tor Project). They are shown in
/// About; the README and LICENSES\README.txt carry the same lines.
pub const TOR_TRADEMARK_LINE: &str = "Tor is a trademark of The Tor Project; all rights reserved.";
pub const TOR_NOT_ENDORSED_LINE: &str =
    "This product is not endorsed or sponsored by, or affiliated with, the Tor Project.";
pub const TOR_PROJECT_URL: &str = "https://torproject.org";

/// Task 304: the "Check Tor connection" button and its texts on the start screen.
pub const CHECK_TOR_BUTTON: &str = "Check Tor connection";
pub const GET_BRIDGES_BUTTON: &str = "Set bridges";
pub const SAVE_BRIDGES_BUTTON: &str = "Save";
pub const TOR_CHECKING: &str = "Checking Tor...";
pub const TOR_WORKS: &str = "Tor works";
pub const TOR_NOT_CONNECTED: &str = "Tor did not connect";
pub const BRIDGES_HINT: &str = "Get bridges at";
pub const BRIDGES_URL: &str = "https://bridges.torproject.org/";
pub const BRIDGES_SAVED: &str = "Saved. The next time the node opens Tor, it uses these bridges.";

/// Task 304: the state of the connection check shown next to the button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TorState {
    Idle,
    Checking,
    Connected,
    NotConnected,
}
/// Task 299: the button that opens the licence file of the program (only on a click).
pub const OPEN_LICENSE_BUTTON: &str = "Open license file";
/// Task 299: the licence file of the program inside the licence folder.
pub const PROJECT_LICENSE_FILE: &str = "Myrtana.txt";

/// Task 299: the licence file of the program next to the executable (inside `LICENSES`).
pub fn project_license_path(exe: &std::path::Path) -> std::path::PathBuf {
    licenses_dir(exe).join(PROJECT_LICENSE_FILE)
}

/// Task 299: the licence folder of the program: `LICENSES` next to the executable.
pub fn licenses_dir(exe: &std::path::Path) -> std::path::PathBuf {
    exe.parent().map_or_else(
        || std::path::PathBuf::from(LICENSES_DIR_NAME),
        |d| d.join(LICENSES_DIR_NAME),
    )
}

/// The third-party components: (name, version, license). The licence texts are in each package.
pub const ABOUT_THIRD_PARTY: [(&str, &str, &str); 3] = [
    ("egui and eframe", "0.38.0", "MIT OR Apache-2.0"),
    // Task 301: the Tor licence text (LICENSES\tor\LICENSE.txt) is 3-clause BSD; the tor binary
    // also prints a GNU GPL notice (tor --version). Both are shown.
    (
        "Tor",
        "0.4.9.17",
        "3-clause BSD; the build also reports the GNU GPL notice (see LICENSES\\tor)",
    ),
    (
        "lyrebird (obfs4 transport)",
        "bundled with Tor",
        "see its package",
    ),
];

/// An item of the strip (the left menu), in the order of the strip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MenuItem {
    /// Task 307: the first tab «Tor»: the status, the checks, the connection.
    Tor,
    /// The node choice screen.
    Node,
    /// The chats screen (contacts).
    Contacts,
    /// Task 265: the own card and "Add contact".
    Profile,
    /// Task 297: the About screen (last item of the strip).
    About,
    /// Task 307: the «Get Bridges» screen (not in the strip; opened from the Tor tab).
    Bridges,
}

/// The items of the strip, top to bottom: "Node", "Profile", "Contacts", "About" (task 297: About last).
pub fn menu_items() -> [MenuItem; 5] {
    // Task 307 (owner): the Tor tab goes after the contacts.
    [
        MenuItem::Node,
        MenuItem::Profile,
        MenuItem::Contacts,
        MenuItem::Tor,
        MenuItem::About,
    ]
}

/// The hover text of a strip item (the node item has none).
pub fn menu_hint(item: MenuItem) -> Option<&'static str> {
    match item {
        MenuItem::Tor => Some(TOR_TITLE),
        MenuItem::Bridges => Some(BRIDGES_TITLE),
        MenuItem::Node => None,
        MenuItem::Contacts => Some(CONTACTS_TITLE),
        MenuItem::Profile => Some(PROFILE_TITLE),
        MenuItem::About => Some(ABOUT_TITLE),
    }
}

/// Whether a strip item can be clicked: "Node" always; "Contacts" and "Profile" only with an open
/// node (task 266, owner's request), and not while the recovery phrase is on the screen.
pub fn menu_item_enabled(item: MenuItem, open: bool, mnemonic_shown: bool) -> bool {
    match item {
        MenuItem::Node | MenuItem::About | MenuItem::Tor | MenuItem::Bridges => true,
        MenuItem::Contacts | MenuItem::Profile => open && !mnemonic_shown,
    }
}

/// Task 266 (R62): the variant of the icon of the profile item of the strip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileIcon {
    /// `profile-gray.png` of `ui\myrtana-icons.zip` (`icon-profile-grey-*.png`).
    Grey,
    /// `profile.png` of `ui\myrtana-icons.zip` (`icon-profile-*.png`).
    Color,
}

/// Task 266 (R62): the profile icon follows the state of the node, as the "Node" icon: grey with
/// a closed node, in colour with an open one (the active item also gets its fill and bar, drawn
/// by the strip).
pub fn profile_icon(open: bool) -> ProfileIcon {
    if open {
        ProfileIcon::Color
    } else {
        ProfileIcon::Grey
    }
}

/// Task 265: "Add contact" on the profile screen is available only with an open node (as on the
/// contacts screen, `ContactsScreen._add_buttons`, ui_chat.py:938).
pub fn profile_add_enabled(open: bool) -> bool {
    open
}

/// What the profile screen shows in place of the card: the card (`own_card`) when the node is
/// open and the card is there; `MSG_OPEN_NODE_FIRST` without an open node; nothing while the
/// card has not come.
pub fn profile_card_text(open: bool, own_card: Option<&str>) -> Option<&str> {
    if open {
        own_card
    } else {
        Some(MSG_OPEN_NODE_FIRST)
    }
}

/// Task 307: the first tab and its texts (English).
pub const TOR_TITLE: &str = "Tor";
/// The heading of the Tor tab.
pub const CONNECT_TOR_HEADING: &str = "Connect to Tor";
pub const BRIDGES_TITLE: &str = "Set bridges";
/// Task 307 (owner): when Tor is connected the second button is «Disconnect», otherwise «Get Bridges».
pub const DISCONNECT_TOR_BUTTON: &str = "Disconnect";
/// Task 307 (owner): no bridges on this PC: the Tor tab asks to set them.
pub const TOR_SET_BRIDGES_HINT: &str = "No bridges set. Set bridges to continue.";
pub const CONNECT_TOR_BUTTON: &str = "Check Tor";
/// The layout of the Tor tab (ui\\myrtana-connect-button.html): the hint under the buttons.
pub const TOR_HINT_IDLE: &str = "Connect to continue to your node.";
pub const TOR_HINT_CONNECTING: &str = "Waiting for Tor to reach 100%.";
pub const TOR_HINT_CONNECTED: &str = "Opening your node...";
pub const TOR_CONNECTED_TEXT: &str = "Tor connected";
pub const TOR_NOT_CONNECTED_TEXT: &str = "Tor not connected";
pub const TOR_NOT_CHECKED_TEXT: &str = "Tor not checked";
pub const CONNECTING_TOR: &str = "Connecting...";

/// Task 307 (owner): the informative status line of the Tor tab: the bridges on this PC (their
/// count) and what Tor is doing. The bridge lines themselves are never shown.
pub fn tor_status_line(state: TorState, bridges: usize) -> String {
    if bridges == 0 {
        return match state {
            TorState::Connected => "bridges no, Tor is ready!".to_owned(),
            TorState::Checking => "bridges no, checking, please wait...".to_owned(),
            TorState::NotConnected => {
                "bridges no, Tor not connected: set bridges to connect".to_owned()
            }
            TorState::Idle => "bridges no: press Check Tor, or set bridges".to_owned(),
        };
    }
    let head = format!("bridges yes ({bridges})");
    match state {
        TorState::Connected => format!("{head}, Tor is ready!"),
        TorState::Checking => format!("{head}, connecting, please wait..."),
        TorState::Idle | TorState::NotConnected => {
            format!("{head}, Tor not connected: press Check Tor")
        }
    }
}

/// The status text of the Tor tab for a state (a state never checked is "not checked").
pub fn tor_status_text(state: TorState) -> &'static str {
    match state {
        TorState::Idle => TOR_NOT_CONNECTED_TEXT,
        TorState::Checking => CONNECTING_TOR,
        TorState::Connected => TOR_CONNECTED_TEXT,
        TorState::NotConnected => TOR_NOT_CONNECTED_TEXT,
    }
}

/// «Connect to Tor» is not active while a check or a connection is running.
pub fn tor_connect_enabled(busy: bool) -> bool {
    !busy
}

/// The hint under the Tor tab buttons.
pub fn tor_hint(state: TorState) -> &'static str {
    match state {
        TorState::Idle | TorState::NotConnected => TOR_HINT_IDLE,
        TorState::Checking => TOR_HINT_CONNECTING,
        TorState::Connected => TOR_HINT_CONNECTED,
    }
}

/// The second button of the Tor tab: «Disconnect» when connected, otherwise «Get Bridges».
pub fn second_button_is_disconnect(state: TorState) -> bool {
    state == TorState::Connected
}

/// The window moves to the node entry as soon as Tor is connected (green).
pub fn enter_node_on(state: TorState) -> bool {
    state == TorState::Connected
}

/// Task 307 (owner): the live check of the bridge text in the «Get Bridges» window.
pub const BRIDGES_ENTER_HINT: &str = "Paste the bridge lines, one per line.";
pub const BRIDGES_LINES_OK: &str = "bridge line(s) look correct.";

/// Task 307 (owner): a short own explanation next to the bridge field (no logo; the official
/// site is only linked, not fetched).
pub const BRIDGES_EXPLAIN: &str = "Bridges are relay addresses that help Tor connect where Tor is blocked. Get bridge lines from the official site, then paste them here, one per line.";
pub const TOR_ATTRIBUTION_LINE: &str =
    "Tor is a trademark of The Tor Project; all rights reserved.";
