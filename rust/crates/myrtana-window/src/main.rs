//! The Myrtana window: the node choice screen (the list of `nodes.json`), the "Create node" and
//! "Open node" steps, the one-time recovery phrase screen and the chats screen (own card, the
//! list of contact names, the close button).
//! The core is reached in a background thread; the UI never blocks on the channel.
//! Every text comes from `ui_texts.py` / `ui_node.py` / `ui_chat.py` / `node_list.py` (see
//! `myrtana_window`); a screen element that has no text there is shown without text.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
// Task 285 (SEC-13): `unsafe` only in `myrtana-memlock`.
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, RichText};
use myrtana_ipc::{CoreClient, DEFAULT_PIPE, Json, Map};
use myrtana_memlock::KillOnCloseJob;
use myrtana_window::{
    ABOUT_DESCRIPTION, ABOUT_LICENSE_LINE, ABOUT_LIMITS, ABOUT_LINKS, ABOUT_THIRD_PARTY,
    ABOUT_VERSION, BRIDGES_HINT, BRIDGES_SAVED, BRIDGES_URL, CARD_HINT, CARD_TITLE, COPIED_DONE,
    COPY_BUTTON, GET_BRIDGES_BUTTON, LICENSES_HINT, MenuItem, OPEN_FOLDER_BUTTON,
    OPEN_LICENSE_BUTTON, SAVE_BRIDGES_BUTTON, TOR_NOT_ENDORSED_LINE, TOR_PROJECT_URL,
    TOR_TRADEMARK_LINE, TorState, licenses_dir, menu_hint, menu_item_enabled, menu_items,
    profile_add_enabled, profile_card_text, project_license_path,
};
use myrtana_window::{
    ADD_CONTACT_BUTTON, ADD_CONTACT_TITLE, BROWSE_BUTTON, CANCEL_BUTTON, CARD_LABEL, CHAT_TITLE,
    CHECK_CARD_BUTTON, CHOOSER_CREATE, CLOSE_BUTTON, CONFIRM_BUTTON, CONTACTS_TITLE, CREATE_BUSY,
    CREATE_BUTTON, CREATE_DONE, CREATE_HINT, CardCheck, ChatItem, ConfirmRefused, ContactRow,
    ERR_CHECK_AGAIN, ERR_NO_CONTACT, ERR_PASSWORD_EMPTY, FOLDER_BUTTON, MESSAGES_PAGE,
    MNEMONIC_SAVED_BUTTON, MNEMONIC_SHOWN_ONCE, MNEMONIC_TITLE, MNEMONIC_WARNING, MSG_CARD_CHECKED,
    MSG_CARD_REMOVED, MSG_CONTACT_RESTORED, MSG_OPEN_NODE_FIRST, MessageRow, NAME_LABEL, NO_VALUE,
    NodeRow, OPEN_BUSY, OPEN_BUTTON, OPEN_DONE, PASSWORD_AGAIN_LABEL, PASSWORD_LABEL,
    REMOVE_BUTTON, REMOVE_TITLE, REMOVED_DONE, RESTORE_BUSY, RESTORE_BUTTON, RESTORE_ENTRY_BUTTON,
    RESTORE_PASSWORD_LABEL, RESTORE_TITLE, RESTORE_WORDS_LABEL, SAFETY_LABEL, TOFU_ACCEPT_BUTTON,
    TOFU_REJECT_BUTTON, TOFU_TITLE, TofuDialog, TofuRequest, WINDOW_TITLE, can_remove,
    close_status, default_store_folder, forget_node, last_time, node_rows, parse_card_confirm,
    parse_card_prepare, parse_contact_rows, parse_create_reply, parse_message_text, parse_messages,
    parse_open_reply, parse_own_card, parse_queue_counts, parse_queue_text, parse_restore_reply,
    parse_send_reply, parse_tofu_answer, parse_tofu_pending, prepare_card_text, prepare_confirm,
    prepare_restore, prepare_send_text, remember_node, remove_prompt, restore_args,
    restore_folder_check, validate_new_password, wipe_text,
};
use myrtana_window::{
    BRIDGES_ENTER_HINT, BRIDGES_EXPLAIN, BRIDGES_LINES_OK, BRIDGES_TITLE, CONNECT_TOR_BUTTON,
    CONNECT_TOR_HEADING, DISCONNECT_TOR_BUTTON, TOR_ATTRIBUTION_LINE, TOR_SET_BRIDGES_HINT,
    enter_node_on, second_button_is_disconnect, tor_connect_enabled, tor_hint, tor_status_line,
};
use myrtana_window::{
    CHAT_INPUT_HEIGHT, DELETE_CHAT_BUTTON, DELETE_CHAT_CONFIRM, DELETE_CHAT_TITLE,
    SEND_BUTTON_SIZE, composer_widths, delete_chat_prompt, layout_items_named, parse_clear_reply,
    short_ik,
};
use myrtana_window::{OpenedBy, RESTORE_HINT_OK, RestoreHint};
use myrtana_window::{
    ProfileIcon, REMOVE_CONTACT_BUTTON, REMOVE_CONTACT_CONFIRM, REMOVE_CONTACT_TITLE,
    parse_remove_reply, profile_icon, remove_contact_prompt,
};
use myrtana_window::{
    SERVER_NOT_FOUND, SERVER_NOT_READY, SERVER_READY_STEP, SERVER_READY_TIMEOUT,
    SERVER_START_FAILED, ServerOwner, StartDecision, owner_after_start, pid_to_stop, pipe_name,
    server_env, server_path, start_decision, wait_ready,
};
use myrtana_window::{mnemonic_text, secret_field, take_secret};
use zeroize::Zeroizing;

/// Task 283 (SEC-02): the ids of the secret input fields (their undo history is turned off,
/// [`no_undo`]).
const ID_PASSWORD: &str = "secret_password";
const ID_PASSWORD_AGAIN: &str = "secret_password_again";
const ID_RESTORE_WORDS: &str = "secret_restore_words";
const ID_RESTORE_PASSWORD: &str = "secret_restore_password";

/// Task 283 (SEC-02): the secret field `id` keeps no undo history. `egui::TextEdit` feeds every
/// text into its undoer (100 copies by default, freed unwiped); with `max_undos = 0` an undo point
/// is dropped as soon as it is made and no copy stays. Called each frame before the field.
fn no_undo(ctx: &egui::Context, id: egui::Id) {
    use egui::util::undoer::{Settings, Undoer};
    let mut state = egui::text_edit::TextEditState::load(ctx, id).unwrap_or_default();
    state.set_undoer(Undoer::with_settings(Settings {
        max_undos: 0,
        ..Settings::default()
    }));
    state.store(ctx, id);
}

const INK: Color32 = Color32::from_rgb(0x17, 0x24, 0x3a);
const MUTED: Color32 = Color32::from_rgb(0x75, 0x81, 0x98);
const PAPER: Color32 = Color32::WHITE;
const BLUE2: Color32 = Color32::from_rgb(0xea, 0xf1, 0xff);
const GREEN: Color32 = Color32::from_rgb(0x17, 0x85, 0x6e);
const BLUE: Color32 = Color32::from_rgb(0x27, 0x68, 0xd8);
const STRIP: Color32 = Color32::from_rgb(0xf8, 0xf9, 0xfb);
const LINE: Color32 = Color32::from_rgb(0xe6, 0xea, 0xf0);
/// The idle border of input fields (`#8792a3` from the mockup), visible on white.
const FIELD_LINE: Color32 = Color32::from_rgb(0x87, 0x92, 0xa3);
const WASH: Color32 = Color32::from_rgb(0xf8, 0xf9, 0xfb);
const RED: Color32 = Color32::from_rgb(0xc0, 0x39, 0x2b);

/// The period of the polling of the chats.
const POLL_EVERY: Duration = Duration::from_secs(2);

/// Width of the strip of sections.
const STRIP_WIDTH: f32 = 74.0;
/// Height of the fields and the buttons.
const CONTROL_HEIGHT: f32 = 24.0;
/// The maximal width of a form.
const FORM_WIDTH: f32 = 456.0;
/// The window width up to which the compact sizes are used (the minimal window is 900 x 600).
const COMPACT_WIDTH: f32 = 1000.0;

fn compact(ui: &egui::Ui) -> bool {
    ui.ctx().content_rect().width() < COMPACT_WIDTH
}

/// The height of the input fields (a little taller than the buttons).
const FIELD_HEIGHT: f32 = 26.0;
/// The width of all buttons, so that they line up (the narrowest that still holds "Create node").
const BUTTON_WIDTH: f32 = 96.0;
/// The text of the remove button in the list of nodes (the owner's wording, see R50).
const REMOVE_ROW: &str = "Remove";

/// The frame of an input field: white inside, a visible grey border.
fn field_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(PAPER)
        .stroke(egui::Stroke::new(1.0, FIELD_LINE))
        .corner_radius(egui::CornerRadius::same(4))
        .inner_margin(egui::Margin::symmetric(5, 4))
}

/// Task 266 (R60): the line of the frame of the message line (the layout `.compose`, #dfe4eb).
const COMPOSE_LINE: Color32 = Color32::from_rgb(0xdf, 0xe4, 0xeb);
/// Task 266 (R60): the vertical inner margin of the frame of the message line (the layout: 8 px).
const COMPOSE_MARGIN_Y: f32 = 8.0;
/// Task 266 (R60): the gap between the field and the send button (the layout: 10 px).
const COMPOSE_GAP: f32 = 10.0;

/// Task 266 (R60): the frame of the message line as in the layout (`.compose`: 1 px line,
/// radius 14, padding 8 10 8 16).
fn compose_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(PAPER)
        .stroke(egui::Stroke::new(1.0, COMPOSE_LINE))
        .corner_radius(egui::CornerRadius::same(14))
        .inner_margin(egui::Margin {
            left: 16,
            right: 10,
            top: COMPOSE_MARGIN_Y as i8,
            bottom: COMPOSE_MARGIN_Y as i8,
        })
}

/// Task 266 (R60): the send button — a blue circle `SEND_BUTTON_SIZE` across with a white arrow
/// up, no text. The icon archive `ui\myrtana-icons.zip` has no arrow, so the arrow is drawn with
/// the painter. A disabled button is pale and does not react to the mouse.
fn send_button(ui: &mut egui::Ui, enabled: bool) -> egui::Response {
    let sense = if enabled {
        egui::Sense::click()
    } else {
        egui::Sense::hover()
    };
    let (rect, response) =
        ui.allocate_exact_size(egui::vec2(SEND_BUTTON_SIZE, SEND_BUTTON_SIZE), sense);
    if ui.is_rect_visible(rect) {
        let fill = if !enabled {
            BLUE.gamma_multiply(0.4)
        } else if response.hovered() {
            BLUE.gamma_multiply(0.85)
        } else {
            BLUE
        };
        let painter = ui.painter();
        let c = rect.center();
        // Rounded square, as in the mockup (radius 10 px), with the arrow drawn on top.
        painter.rect_filled(rect, 10.0, fill);
        let stroke = egui::Stroke::new(2.0, Color32::WHITE);
        painter.line_segment(
            [c + egui::vec2(0.0, 7.0), c + egui::vec2(0.0, -7.0)],
            stroke,
        );
        painter.line(
            vec![
                c + egui::vec2(-5.5, -1.5),
                c + egui::vec2(0.0, -7.0),
                c + egui::vec2(5.5, -1.5),
            ],
            stroke,
        );
    }
    if enabled {
        response.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        response
    }
}

/// The same size for every button.
/// Task 302: how far the own chat messages (with their date and status) sit from the right edge.
const OWN_MESSAGE_INSET: f32 = 24.0;

fn sized(button: egui::Button<'static>) -> egui::Button<'static> {
    button.min_size(egui::vec2(BUTTON_WIDTH, CONTROL_HEIGHT))
}

/// The main button: a flat blue fill, white text.
fn primary(text: &str) -> egui::Button<'static> {
    sized(
        egui::Button::new(RichText::new(text).color(Color32::WHITE))
            .fill(BLUE)
            .stroke(egui::Stroke::new(1.0, BLUE)),
    )
}

fn apply_style(ctx: &egui::Context) {
    let mut v = egui::Visuals::light();
    v.override_text_color = Some(INK);
    v.panel_fill = PAPER;
    v.window_fill = PAPER;
    v.extreme_bg_color = WASH;
    v.selection.bg_fill = BLUE2;
    v.selection.stroke = egui::Stroke::new(1.0, BLUE);
    v.window_shadow = egui::Shadow::NONE;
    v.popup_shadow = egui::Shadow::NONE;
    let line = egui::Stroke::new(1.0, LINE);
    // Text fields draw their frame from the non-interactive widget stroke as well.
    v.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0, FIELD_LINE);
    for w in [
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
    ] {
        w.bg_stroke = line;
        w.corner_radius = egui::CornerRadius::same(4);
    }
    v.widgets.inactive.weak_bg_fill = PAPER;
    v.widgets.hovered.weak_bg_fill = BLUE2;
    v.widgets.active.weak_bg_fill = BLUE2;
    v.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, BLUE);
    // Input fields take their frame from the inactive/active widget strokes:
    // a visible grey border when idle, blue when hovered or focused.
    v.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, FIELD_LINE);
    v.widgets.active.bg_stroke = egui::Stroke::new(1.0, BLUE);
    ctx.set_visuals(v);
    ctx.global_style_mut(|st| {
        st.spacing.interact_size.y = CONTROL_HEIGHT;
        st.spacing.button_padding = egui::vec2(8.0, 4.0);
        st.spacing.item_spacing = egui::vec2(5.0, 4.0);
    });
}

enum Request {
    /// Password and the folder of the store (`store_path` is sent only when set).
    /// Task 283: the password (and the words) in `Zeroizing`; moved into the request map, which
    /// wipes itself on drop (`myrtana_ipc::Map`).
    Open(Zeroizing<String>, Option<String>),
    Create(Zeroizing<String>, Option<String>),
    /// Task 255: `restore_node` with the password and the normalized words; task 263: and the
    /// folder of the store (`store_path` is sent only when set, as for `Create`).
    Restore(Zeroizing<String>, Zeroizing<String>, Option<String>),
    Close,
    OwnCard,
    /// One polling pass: the contacts with the last message, and, for the selected contact (IK),
    /// the conversation and the queue notes. `known` are the msg_ids whose text is already held.
    Poll(Option<String>, Vec<String>),
    /// `send` to the contact (IK) with the text.
    Send(String, String),
    /// `card_import_prepare` with the card text (without the outer whitespace).
    CardPrepare(String),
    /// `card_import_confirm` with the token and the name.
    CardConfirm(String, String),
    /// `tofu_pending` (task 253b).
    TofuPending,
    /// `tofu_answer` with the request id and the answer (task 253b).
    TofuAnswer(String, bool),
    /// Task 266: `clear_messages` of the contact (IK).
    ClearMessages(String),
    /// Task 266 (R62): `remove_contact` of the contact (IK).
    RemoveContact(String),
}

/// The result of one polling pass; a part is `None` when its command failed (the screen keeps the
/// previous data and shows nothing: no text exists for a background failure).
struct ChatData {
    contacts: Option<Vec<(ContactRow, String)>>,
    selected: Option<String>,
    messages: Option<Vec<MessageRow>>,
    texts: Vec<(String, String)>,
    notes: Vec<String>,
}

enum Reply {
    Connected(bool),
    /// Task 280: the server next to the window could not be started or did not answer in time.
    Server(&'static str),
    Opened(Result<(), String>),
    Created(Result<Vec<String>, String>),
    Restored(Result<&'static str, String>),
    Closed(Result<&'static str, String>),
    Chats(ChatData),
    OwnCard(Option<String>),
    Sent(Result<String, String>),
    CardChecked(Result<CardCheck, String>),
    CardConfirmed(Result<&'static str, ConfirmRefused>),
    /// The parsed `tofu_pending`; a failure or a reply not parsed is `None` (nothing is shown,
    /// the next poll asks again).
    Tofu(Option<TofuRequest>),
    /// `tofu_answer` came back; `false` when its reply was not parsed.
    TofuAnswered(bool),
    /// Task 266: `clear_messages` of the contact (IK) came back: the status text or the error.
    Cleared(String, Result<&'static str, String>),
    /// Task 266 (R62): `remove_contact` of the contact (IK) came back: the status text or the
    /// error.
    ContactRemoved(String, Result<&'static str, String>),
}

/// One polling pass in the worker thread (task 244): `contacts_list`, `messages_list` with
/// `limit` 1 for each contact, then for the selected one `messages_list`, `message_get` for the
/// texts not held yet, `queue` and `queue_state`.
fn poll_chats(client: &mut CoreClient, selected: Option<String>, known: &[String]) -> ChatData {
    let call = |client: &mut CoreClient, name: &str, args: Map| client.call(name, args).ok();
    let mut data = ChatData {
        contacts: None,
        selected: selected.clone(),
        messages: None,
        texts: Vec::new(),
        notes: Vec::new(),
    };
    if let Some(rows) =
        call(client, "contacts_list", Map::new()).and_then(|m| parse_contact_rows(&m).ok())
    {
        let mut out = Vec::new();
        for row in rows {
            let mut args = Map::new();
            args.insert("contact", Json::from(row.ik.clone()));
            args.insert("limit", Json::Int(1));
            let last = call(client, "messages_list", args)
                .and_then(|m| parse_messages(&m).ok())
                .map(|m| last_time(&m, 0))
                .unwrap_or_default();
            out.push((row, last));
        }
        data.contacts = Some(out);
    }
    let Some(ik) = selected else {
        return data;
    };
    let mut args = Map::new();
    args.insert("contact", Json::from(ik.clone()));
    args.insert("limit", Json::Int(MESSAGES_PAGE));
    data.messages = call(client, "messages_list", args).and_then(|m| parse_messages(&m).ok());
    for m in data.messages.iter().flatten() {
        if known.contains(&m.msg_id) {
            continue;
        }
        let mut args = Map::new();
        args.insert("contact", Json::from(ik.clone()));
        args.insert("msg_id", Json::from(m.msg_id.clone()));
        if let Some(t) = call(client, "message_get", args).and_then(|r| parse_message_text(&r)) {
            data.texts.push((m.msg_id.clone(), t));
        }
    }
    let mut args = Map::new();
    args.insert("contact", Json::from(ik));
    if let Some((waiting, expired)) =
        call(client, "queue", args).and_then(|m| parse_queue_counts(&m))
    {
        for (n, status) in [(waiting, "WAITING_KEYS"), (expired, "EXPIRED")] {
            if n > 0 {
                let mut args = Map::new();
                args.insert("status", Json::from(status));
                if let Some(t) =
                    call(client, "queue_state", args).and_then(|m| parse_queue_text(&m))
                {
                    data.notes.push(t);
                }
            }
        }
    }
    data
}

/// Task 280: the server this window started: its owner state, the process (stopped by its PID on
/// closing) and, on Windows, a kill-on-close job that ends it if the window dies without
/// `on_exit`. Shared by the worker (which starts it) and the window (which stops it).
#[derive(Default)]
struct OwnServer {
    owner: ServerOwner,
    child: Option<Child>,
    job: Option<KillOnCloseJob>,
}

type ServerSlot = Arc<Mutex<OwnServer>>;

fn lock_server(slot: &ServerSlot) -> MutexGuard<'_, OwnServer> {
    slot.lock().unwrap_or_else(|e| e.into_inner())
}

/// `CREATE_NO_WINDOW`: the started server gets no console window of its own.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Task 280: starts `myrtana-server` next to the window (`current_exe()`), with the same channel
/// name and the Tor variables of the window, and waits for its channel (at most
/// `SERVER_READY_TIMEOUT`). The process is kept in `slot`; nothing is printed (no PID, no path).
fn start_server(
    pipe: &str,
    slot: &ServerSlot,
    client: &mut CoreClient,
) -> Result<(), &'static str> {
    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| server_path(&p))
        .filter(|p| p.is_file())
        .ok_or(SERVER_NOT_FOUND)?;
    let mut cmd = Command::new(&exe);
    cmd.envs(server_env(|k| std::env::var(k).ok(), pipe))
        .stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    // Linux: the server ends with the worker thread of the window (PDEATHSIG, task 252).
    myrtana_memlock::parent_death::arm_parent_death(&mut cmd);
    let child = cmd.spawn().map_err(|_| SERVER_START_FAILED)?;
    let pid = child.id();
    {
        let mut s = lock_server(slot);
        // Windows: a safety net if the window ends without `on_exit` (Unsupported elsewhere).
        s.job = KillOnCloseJob::for_child(&child).ok();
        s.child = Some(child);
        s.owner = ServerOwner::Own(pid);
    }
    let exited = |slot: &ServerSlot| {
        lock_server(slot)
            .child
            .as_mut()
            .is_none_or(|c| !matches!(c.try_wait(), Ok(None)))
    };
    let ready = wait_ready(
        || client.connect().is_ok(),
        || exited(slot),
        thread::sleep,
        SERVER_READY_TIMEOUT,
        SERVER_READY_STEP,
    );
    let gone = exited(slot);
    let mut s = lock_server(slot);
    s.owner = owner_after_start(pid, ready, gone);
    if gone {
        s.child = None;
        s.job = None;
    }
    if ready { Ok(()) } else { Err(SERVER_NOT_READY) }
}

/// Task 280: stops the server of this window by its saved PID (never by name; a server of
/// someone else is never touched) and waits for its end. Its tor processes end with it: the
/// Job Object of task 247 (Windows) and PDEATHSIG of task 252 (Linux) are held by the server
/// process and act on any end of it.
fn stop_own_server(slot: &ServerSlot) {
    let mut s = lock_server(slot);
    let Some(pid) = pid_to_stop(s.owner) else {
        return;
    };
    if let Some(mut child) = s.child.take()
        && child.id() == pid
    {
        let _ = child.kill();
        let _ = child.wait();
    }
    s.job = None;
    s.owner = ServerOwner::Nobody;
}

fn worker(rx: Receiver<Request>, tx: Sender<Reply>, ctx: egui::Context, server: ServerSlot) {
    let pipe = pipe_name(|k| std::env::var(k).ok(), DEFAULT_PIPE);
    let mut client = CoreClient::new(pipe.clone());
    let send = |r: Reply| {
        let _ = tx.send(r);
        ctx.request_repaint();
    };
    // Task 280: a channel that answers belongs to a server started by hand or by another window:
    // it is used and never stopped. Otherwise the window starts its own server.
    match start_decision(client.connect().is_ok()) {
        StartDecision::UseRunning => lock_server(&server).owner = ServerOwner::Foreign,
        StartDecision::Start => {
            if let Err(t) = start_server(&pipe, &server, &mut client) {
                send(Reply::Server(t));
            }
        }
    }
    loop {
        if client.is_connected() || client.connect().is_ok() {
            break;
        }
        send(Reply::Connected(false));
        thread::sleep(Duration::from_secs(2));
    }
    send(Reply::Connected(true));
    while let Ok(req) = rx.recv() {
        match req {
            Request::Open(mut password, folder) => {
                let mut args = Map::new();
                args.insert("password", Json::from(std::mem::take(&mut *password)));
                if let Some(f) = folder {
                    args.insert("store_path", Json::from(f));
                }
                let r = client.call("open_node", args);
                send(Reply::Opened(parse_open_reply(&r)));
            }
            Request::Create(mut password, folder) => {
                let mut args = Map::new();
                args.insert("password", Json::from(std::mem::take(&mut *password)));
                if let Some(f) = folder {
                    args.insert("store_path", Json::from(f));
                }
                let r = client.call("create_node", args);
                send(Reply::Created(parse_create_reply(&r)));
            }
            Request::Restore(mut password, mut mnemonic, folder) => {
                let args = restore_args(
                    std::mem::take(&mut *password),
                    std::mem::take(&mut *mnemonic),
                    folder,
                );
                let r = client.call("restore_node", args);
                send(Reply::Restored(parse_restore_reply(&r)));
            }
            Request::Close => {
                let r = client.call("close_node", Map::new());
                send(Reply::Closed(close_status(&r)));
            }
            Request::CardPrepare(card) => {
                let mut args = Map::new();
                args.insert("card", Json::from(card));
                let r = client.call("card_import_prepare", args);
                send(Reply::CardChecked(parse_card_prepare(&r)));
            }
            Request::CardConfirm(token, name) => {
                let mut args = Map::new();
                args.insert("token", Json::from(token));
                args.insert("display_name", Json::from(name));
                let r = client.call("card_import_confirm", args);
                send(Reply::CardConfirmed(parse_card_confirm(&r)));
            }
            Request::TofuPending => {
                // A failure of the channel or a reply not parsed: nothing, the next poll asks.
                let r = client
                    .call("tofu_pending", Map::new())
                    .ok()
                    .and_then(|m| parse_tofu_pending(&m).ok())
                    .flatten();
                send(Reply::Tofu(r));
            }
            Request::TofuAnswer(id, accept) => {
                let mut args = Map::new();
                args.insert("id", Json::from(id));
                args.insert("accept", Json::Bool(accept));
                let delivered = client
                    .call("tofu_answer", args)
                    .ok()
                    .is_some_and(|m| parse_tofu_answer(&m).is_ok());
                send(Reply::TofuAnswered(delivered));
            }
            Request::Poll(selected, known) => {
                send(Reply::Chats(poll_chats(&mut client, selected, &known)));
            }
            Request::Send(ik, text) => {
                let mut args = Map::new();
                args.insert("contact", Json::from(ik));
                let len = text.len();
                args.insert("text", Json::from(text));
                let r = client.call("send", args);
                send(Reply::Sent(parse_send_reply(&r, len)));
            }
            Request::OwnCard => {
                let card = client
                    .call("own_card", Map::new())
                    .ok()
                    .and_then(|m| parse_own_card(&m));
                send(Reply::OwnCard(card));
            }
            Request::ClearMessages(ik) => {
                let mut args = Map::new();
                args.insert("contact", Json::from(ik.clone()));
                let r = client.call("clear_messages", args);
                send(Reply::Cleared(ik, parse_clear_reply(&r)));
            }
            Request::RemoveContact(ik) => {
                let mut args = Map::new();
                args.insert("contact", Json::from(ik.clone()));
                let r = client.call("remove_contact", args);
                send(Reply::ContactRemoved(ik, parse_remove_reply(&r)));
            }
        }
    }
}

/// The screens before a node is open.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The list of nodes.
    Choose,
    /// The password of the chosen node.
    OpenPassword,
    /// The folder and two passwords of a new node.
    Create,
    /// Task 255: the 12 words and the new password (`ui_mnemonic.RestoreScreen`).
    Restore,
}

fn path_of(folder: &str) -> Option<String> {
    let f = folder.trim();
    (!f.is_empty()).then(|| f.to_owned())
}

/// The native folder dialog runs in its own thread; the folder comes back through `tx`.
fn pick_folder(tx: Sender<String>, ctx: egui::Context) {
    thread::spawn(move || {
        if let Some(p) = rfd::FileDialog::new().pick_folder() {
            let _ = tx.send(p.to_string_lossy().into_owned());
            ctx.request_repaint();
        }
    });
}

struct App {
    tx: Sender<Request>,
    rx: Receiver<Reply>,
    browse_tx: Sender<String>,
    browse_rx: Receiver<String>,
    ctx: egui::Context,
    connected: bool,
    open: bool,
    /// The folder of the open node (`None` when no node is open).
    open_folder: Option<String>,
    busy: bool,
    step: Step,
    /// Task 283 (SEC-02): the password, its repeat and the words are `Zeroizing` buffers reserved
    /// once (`secret_field`); wiped by `wipe_text` / `take_secret` (`zeroize`), never by `clear`.
    password: Zeroizing<String>,
    password_again: Zeroizing<String>,
    /// Task 255: the words typed on the restore screen; wiped after the request, on "Cancel"
    /// and after the reply. Never logged, never copied.
    restore_words: Zeroizing<String>,
    /// The folder of the store: the chosen node, the folder of the dialog or the default one.
    folder: String,
    /// The folder of the request in flight (to remember it after a success).
    pending_folder: Option<String>,
    /// The saved list of nodes (`nodes.json`) and its path.
    list_path: String,
    rows: Vec<NodeRow>,
    list_warning: Option<&'static str>,
    /// The folder of the row whose removal from the list awaits confirmation.
    confirm_remove: Option<String>,
    /// The recovery phrase, only while its screen is shown; never logged, never copyable.
    /// Task 283: the lines "N. word" built once (`mnemonic_text`), wiped when dropped.
    mnemonic: Option<Zeroizing<String>>,
    message: Option<String>,
    /// The message is an error (shown in red; its text says it as well).
    message_error: bool,
    contacts: Vec<(ContactRow, String)>,
    /// The IK of the contact whose conversation is shown.
    selected: Option<String>,
    messages: Vec<MessageRow>,
    /// `message_get` texts of the shown conversation (cleared with it).
    texts: HashMap<String, String>,
    /// The queue texts (`queue_state`) of the selected contact.
    notes: Vec<String>,
    input: String,
    send_busy: bool,
    /// The result of the last send: (is an error, text).
    send_note: Option<(bool, String)>,
    /// Task 266: the IK of the contact whose "Delete chat" awaits the confirmation.
    confirm_clear: Option<String>,
    /// Task 266: a `clear_messages` is in flight.
    clear_busy: bool,
    /// Task 266 (R62): the IK of the contact whose removal awaits the confirmation.
    confirm_remove_contact: Option<String>,
    /// Task 266 (R62): a `remove_contact` is in flight.
    remove_busy: bool,
    poll_pending: bool,
    last_poll: Instant,
    own_card: Option<String>,
    /// The item of the strip whose screen is shown (task 265: node, contacts or profile).
    /// The contacts screen is shown only with an open node.
    view: MenuItem,
    /// The "Add contact" dialog (`ui_chat.AddContactDialog`), while it is open.
    add: Option<AddContact>,
    /// The TOFU request dialog (task 253b).
    tofu: TofuDialog,
    tofu_poll_pending: bool,
    last_tofu_poll: Instant,
    /// Task 279: the contacts message after a restore (shown once, closed by "OK").
    restore_hint: RestoreHint,
    icons: Icons,
    /// Task 280: the server started by this window (stopped by its PID on closing).
    server: ServerSlot,
    /// Task 304: the state of the "Check Tor connection" check and the channel of its result.
    tor_state: TorState,
    tor_rx: Option<std::sync::mpsc::Receiver<bool>>,
    /// Task 304: the bridges panel after a failed check. The text is kept only in memory.
    bridges_text: String,
    /// Task 307 (owner, 2026-12-16): «Get Bridges» opens a separate window for the bridge lines.
    bridges_window_open: bool,
    /// Task 307 (owner): bridges are set on this PC (read at start and after a save).
    bridges_present: bool,
    /// Task 307: how many bridge lines are set on this PC (for the status line).
    bridges_count: usize,
    bridges_message: Option<String>,
}

/// The state of the "Add contact" dialog. No `Debug`: the card, the token and the safety
/// number are never printed.
#[derive(Default)]
struct AddContact {
    card: String,
    /// The token of the last check; dropped when the card is edited.
    token: Option<String>,
    safety: Option<String>,
    name: String,
    status: String,
    /// A request is in flight: the fields and the buttons wait.
    busy: bool,
    /// Task 305: the contact was removed before (the same card is added again).
    removed: bool,
}

impl AddContact {
    /// `AddContactDialog._drop_token`: the safety number back to `NO_VALUE`, the name and
    /// "Confirm" disabled.
    fn drop_token(&mut self) {
        self.token = None;
        self.safety = None;
    }

    /// `AddContactDialog._clear_fields`.
    fn clear(&mut self) {
        self.drop_token();
        self.card.clear();
        self.name.clear();
    }
}

/// Decodes a PNG into a texture; `None` when the bytes are not a valid PNG (text without an icon).
/// Task 307: opens a web link in the browser of the system (the link works in the second window too).
fn open_in_browser(url: &str) {
    #[cfg(windows)]
    let _ = std::process::Command::new("explorer").arg(url).spawn();
    #[cfg(not(windows))]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
}

/// Task 307: the number of bridge lines set on this PC (`MYRTANA_BRIDGES` or `bridges.txt`).
fn saved_bridges_count() -> usize {
    let env = std::env::var("MYRTANA_BRIDGES").unwrap_or_default();
    let text = if env.trim().is_empty() {
        myrtana_tor::bridges::read_bridges_file(&|k| std::env::var_os(k))
    } else {
        env
    };
    myrtana_tor::bridges::parse_bridges(&text).map_or(0, |v| v.len())
}

/// Task 307: bridge lines are set: `MYRTANA_BRIDGES`, or the saved `bridges.txt`.
fn bridges_saved() -> bool {
    let env = std::env::var("MYRTANA_BRIDGES").unwrap_or_default();
    !env.trim().is_empty()
        || !myrtana_tor::bridges::read_bridges_file(&|k| std::env::var_os(k))
            .trim()
            .is_empty()
}

fn load_png(ctx: &egui::Context, name: &str, bytes: &[u8]) -> Option<egui::TextureHandle> {
    let img = image::load_from_memory_with_format(bytes, image::ImageFormat::Png)
        .ok()?
        .to_rgba8();
    let size = [img.width() as usize, img.height() as usize];
    let color = egui::ColorImage::from_rgba_unmultiplied(size, img.as_raw());
    Some(ctx.load_texture(name, color, egui::TextureOptions::LINEAR))
}

/// Picks the 24 px or the 48 px PNG of an icon by the screen scale.
macro_rules! icon {
    ($ctx:expr, $name:literal) => {
        if $ctx.pixels_per_point() >= 1.5 {
            load_png(
                $ctx,
                $name,
                include_bytes!(concat!("../../../assets/icons/icon-", $name, "-48.png")),
            )
        } else {
            load_png(
                $ctx,
                $name,
                include_bytes!(concat!("../../../assets/icons/icon-", $name, "-24.png")),
            )
        }
    };
}

/// The icons of the window, decoded once; a missing icon is `None`. Only the logo and the
/// menu items have icons; buttons and messages are text only.
struct Icons {
    logo: Option<egui::TextureHandle>,
    contacts_blue: Option<egui::TextureHandle>,
    contacts_grey: Option<egui::TextureHandle>,
    /// Task 265: `profile.png` of `ui\myrtana-icons.zip` (the blue icon, 24/48 px).
    profile: Option<egui::TextureHandle>,
    /// Task 266 (R62): `profile-gray.png` of `ui\myrtana-icons.zip` (24/48 px), closed node.
    profile_grey: Option<egui::TextureHandle>,
    /// Task 297: `icon-about-24/48.png` (copied from `ui\myrtana-icons\png-24|48\about.png`).
    about: Option<egui::TextureHandle>,
    online: Option<egui::TextureHandle>,
    offline: Option<egui::TextureHandle>,
    /// Task 304: the Tor status circles (green online, red offline), from the SVG of `ui\myrtana-icons`.
    tor_online: Option<egui::TextureHandle>,
    tor_offline: Option<egui::TextureHandle>,
    /// Task 307 (Milten, owner's icon): the blue browser icon of the Tor tab in the left strip.
    /// Task 307 (owner): the Tor tab icon: plain when bridges are on this PC, with a red dot when not.
    rail_tor_plain: Option<egui::TextureHandle>,
    rail_tor_offline: Option<egui::TextureHandle>,
}

impl Icons {
    fn load(ctx: &egui::Context) -> Self {
        Self {
            logo: load_png(
                ctx,
                "logo",
                include_bytes!("../../../assets/icons/logo-84.png"),
            ),
            contacts_blue: icon!(ctx, "contacts-blue"),
            contacts_grey: icon!(ctx, "contacts-grey"),
            profile: icon!(ctx, "profile"),
            profile_grey: icon!(ctx, "profile-grey"),
            about: icon!(ctx, "about"),
            online: icon!(ctx, "node-online"),
            offline: icon!(ctx, "node-offline"),
            tor_online: icon!(ctx, "tor-online"),
            tor_offline: icon!(ctx, "tor-offline"),
            rail_tor_plain: icon!(ctx, "rail-browser-plain"),
            rail_tor_offline: icon!(ctx, "rail-browser-offline"),
        }
    }
}

/// The size of a menu icon, in points.
const ICON_SIZE: f32 = 24.0;
/// The menu button size and corner radius, in points.
const MENU_BUTTON: f32 = 46.0;
const MENU_RADIUS: f32 = 14.0;

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let (tx, wrx) = channel();
        let (wtx, rx) = channel();
        let (browse_tx, browse_rx) = channel();
        let ctx = cc.egui_ctx.clone();
        let wctx = ctx.clone();
        let server = ServerSlot::default();
        let wserver = Arc::clone(&server);
        thread::spawn(move || worker(wrx, wtx, wctx, wserver));
        let mut app = Self {
            tx,
            rx,
            browse_tx,
            browse_rx,
            ctx,
            connected: false,
            open: false,
            busy: false,
            step: Step::Choose,
            password: secret_field(),
            password_again: secret_field(),
            restore_words: secret_field(),
            folder: default_store_folder(|k| std::env::var(k).ok()),
            pending_folder: None,
            list_path: myrtana_store::node_list::default_list_path(),
            rows: Vec::new(),
            list_warning: None,
            confirm_remove: None,
            mnemonic: None,
            message: None,
            message_error: false,
            contacts: Vec::new(),
            selected: None,
            messages: Vec::new(),
            texts: HashMap::new(),
            notes: Vec::new(),
            input: String::new(),
            send_busy: false,
            send_note: None,
            confirm_clear: None,
            clear_busy: false,
            confirm_remove_contact: None,
            remove_busy: false,
            poll_pending: false,
            last_poll: Instant::now(),
            own_card: None,
            // Task 307 (owner): with bridges the window opens on the node choice, without them on the Tor tab.
            view: if bridges_saved() {
                MenuItem::Node
            } else {
                MenuItem::Tor
            },
            add: None,
            tofu: TofuDialog::default(),
            tofu_poll_pending: false,
            last_tofu_poll: Instant::now(),
            restore_hint: RestoreHint::default(),
            open_folder: None,
            icons: Icons::load(&cc.egui_ctx),
            server,
            tor_state: TorState::Idle,
            tor_rx: None,
            bridges_text: String::new(),
            bridges_present: bridges_saved(),
            bridges_count: saved_bridges_count(),
            bridges_window_open: false,
            bridges_message: None,
        };
        app.reload_list();
        app
    }

    /// A message line (text only).
    fn message_label(&self, ui: &mut egui::Ui, text: &str, color: Color32) {
        ui.label(RichText::new(text).color(color));
    }

    fn say(&mut self, error: bool, text: String) {
        self.message = Some(text);
        self.message_error = error;
    }

    fn reload_list(&mut self) {
        let (rows, warn) = node_rows(&self.list_path);
        self.rows = rows;
        self.list_warning = warn;
    }

    /// Writes the node of the request into `nodes.json` and re-reads the list.
    fn remember(&mut self) {
        if let Some(folder) = self.pending_folder.take() {
            let r = remember_node(
                &self.list_path,
                &folder,
                myrtana_memlock::drives::volume_serial,
                myrtana_memlock::drives::drive_type,
            );
            if let Err(t) = r {
                self.say(true, t.to_owned());
            }
            self.reload_list();
        }
    }

    fn enter_chats(&mut self) {
        self.open = true;
        self.view = MenuItem::Contacts;
        let _ = self.tx.send(Request::OwnCard);
        self.poll_now();
    }

    /// The chats screen is shown: an open node, no recovery phrase, the contacts item.
    fn chats(&self) -> bool {
        self.open && self.mnemonic.is_none() && self.view == MenuItem::Contacts
    }

    /// The profile screen is shown (task 265): the profile item, no recovery phrase.
    fn profile(&self) -> bool {
        self.mnemonic.is_none() && self.view == MenuItem::Profile
    }

    /// Asks the worker for one polling pass (not while one is in flight).
    fn poll_now(&mut self) {
        if self.poll_pending {
            return;
        }
        self.poll_pending = true;
        self.last_poll = Instant::now();
        let known = self.texts.keys().cloned().collect();
        let _ = self.tx.send(Request::Poll(self.selected.clone(), known));
    }

    /// Asks the worker for `tofu_pending` (not while one is in flight).
    fn tofu_poll_now(&mut self) {
        if self.tofu_poll_pending {
            return;
        }
        self.tofu_poll_pending = true;
        self.last_tofu_poll = Instant::now();
        let _ = self.tx.send(Request::TofuPending);
    }

    /// The TOFU request dialog (task 253b): the title, the safety number of the request, the
    /// "Accept" and "Reject" buttons (`tofu_answer`). It closes only by a button.
    fn tofu_dialog(&mut self, ctx: &egui::Context) {
        let Some(r) = self.tofu.current() else {
            return;
        };
        let ready = self.connected && !self.tofu.busy();
        let mut answer: Option<bool> = None;
        egui::Modal::new(egui::Id::unique("tofu_request")).show(ctx, |ui| {
            ui.set_max_width(FORM_WIDTH);
            ui.label(RichText::new(TOFU_TITLE).strong());
            ui.add_space(8.0);
            ui.label(SAFETY_LABEL);
            ui.label(RichText::new(&r.safety_number).monospace().strong());
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.add_enabled(ready, primary(TOFU_ACCEPT_BUTTON)).clicked() {
                    answer = Some(true);
                }
                if ui
                    .add_enabled(ready, sized(egui::Button::new(TOFU_REJECT_BUTTON)))
                    .clicked()
                {
                    answer = Some(false);
                }
            });
        });
        if let Some((id, accept)) = answer.and_then(|a| self.tofu.answer(a)) {
            let _ = self.tx.send(Request::TofuAnswer(id, accept));
        }
    }

    /// Task 279: the message after a restore (`RESTORE_CONTACTS_HINT`) with "OK"; it closes by
    /// "OK" or by Escape. Deviation from the Python reference, R-number to be assigned by Milten.
    fn restore_hint_dialog(&mut self, ctx: &egui::Context) {
        let Some(text) = self.restore_hint.text() else {
            return;
        };
        let mut ok = false;
        let modal = egui::Modal::new(egui::Id::unique("restore_hint")).show(ctx, |ui| {
            ui.set_max_width(FORM_WIDTH);
            ui.label(text);
            ui.add_space(8.0);
            ok = ui.add(primary(RESTORE_HINT_OK)).clicked();
        });
        if ok || modal.should_close() {
            self.restore_hint.dismiss();
        }
    }

    fn clear_conversation(&mut self) {
        self.messages.clear();
        self.texts.clear();
        self.notes.clear();
        self.input.clear();
        self.send_note = None;
    }

    fn poll(&mut self) {
        while let Ok(p) = self.browse_rx.try_recv() {
            // Task 263: on the restore screen a folder with `keys.sqlite` is not accepted
            // (`ui_node.set_folder`, ui_node.py:573-574).
            if self.step == Step::Restore
                && let Err(t) = restore_folder_check(&p)
            {
                self.say(true, t.to_owned());
                continue;
            }
            self.folder = p;
        }
        while let Ok(r) = self.rx.try_recv() {
            match r {
                Reply::Connected(c) => self.connected = c,
                Reply::Server(t) => self.say(true, t.to_owned()),
                Reply::Opened(res) => {
                    self.busy = false;
                    match res {
                        Ok(()) => {
                            self.step = Step::Choose;
                            self.say(false, OPEN_DONE.to_owned());
                            self.restore_hint.on_entry(OpenedBy::Opened);
                            self.open_folder.clone_from(&self.pending_folder);
                            self.remember();
                            self.reload_list();
                            self.enter_chats();
                        }
                        Err(t) => {
                            // The window stays on the choice screen.
                            self.pending_folder = None;
                            self.step = Step::Choose;
                            self.say(true, t);
                        }
                    }
                }
                Reply::Created(res) => {
                    self.busy = false;
                    match res {
                        Ok(mut words) => {
                            self.mnemonic = Some(mnemonic_text(&mut words));
                            self.step = Step::Choose;
                            self.say(false, CREATE_DONE.to_owned());
                            self.restore_hint.on_entry(OpenedBy::Created);
                            // The created node is the open one now: mark it and refresh the list.
                            self.open_folder.clone_from(&self.pending_folder);
                            self.remember();
                            self.reload_list();
                            self.enter_chats();
                        }
                        Err(t) => {
                            self.pending_folder = None;
                            self.say(true, t);
                        }
                    }
                }
                Reply::Restored(res) => {
                    self.busy = false;
                    match res {
                        Ok(text) => {
                            // `RestoreScreen._poll` (ui_mnemonic.py:291-294): the fields are
                            // cleared; the restored node is open in the core.
                            wipe_text(&mut self.restore_words);
                            wipe_text(&mut self.password);
                            self.step = Step::Choose;
                            self.say(false, text.to_owned());
                            // Task 279: the contacts message, once (deviation, R-number to be
                            // assigned by Milten).
                            self.restore_hint.on_entry(OpenedBy::Restored);
                            self.open_folder.clone_from(&self.pending_folder);
                            self.remember();
                            self.reload_list();
                            self.enter_chats();
                        }
                        Err(t) => {
                            // `RestoreScreen._poll` (ui_mnemonic.py:295-296): only the password
                            // is cleared on an error.
                            wipe_text(&mut self.password);
                            self.pending_folder = None;
                            self.say(true, t);
                        }
                    }
                }
                Reply::Closed(res) => {
                    self.busy = false;
                    match res {
                        Ok(status) => {
                            self.open = false;
                            self.open_folder = None;
                            self.view = MenuItem::Node;
                            self.contacts.clear();
                            self.selected = None;
                            self.clear_conversation();
                            self.confirm_clear = None;
                            self.own_card = None;
                            if let Some(a) = &mut self.add {
                                a.clear();
                            }
                            self.add = None;
                            self.tofu.clear();
                            self.restore_hint.dismiss();
                            // `ui_node_select._close_node` (ui_node_select.py:800).
                            self.say(false, status.to_owned());
                            self.step = Step::Choose;
                            self.reload_list();
                        }
                        Err(t) => self.say(true, t),
                    }
                }
                Reply::CardChecked(res) => {
                    // A reply for a dialog that is already closed is dropped.
                    let Some(a) = &mut self.add else { continue };
                    a.busy = false;
                    match res {
                        Ok(c) => {
                            a.token = Some(c.token);
                            a.safety = Some(c.safety_number);
                            a.removed = c.was_removed;
                            a.status = if c.was_removed {
                                MSG_CARD_REMOVED.to_owned()
                            } else {
                                MSG_CARD_CHECKED.to_owned()
                            };
                        }
                        Err(t) => a.status = t,
                    }
                }
                Reply::CardConfirmed(res) => {
                    let Some(a) = &mut self.add else { continue };
                    a.busy = false;
                    match res {
                        Ok(text) => {
                            // `AddContactDialog.confirm`: fields cleared, the dialog closed, the
                            // contacts refreshed (`ContactsScreen._contact_added`).
                            let said = if a.removed {
                                MSG_CONTACT_RESTORED
                            } else {
                                text
                            };
                            a.clear();
                            self.add = None;
                            self.say(false, said.to_owned());
                            self.poll_pending = false;
                            self.poll_now();
                        }
                        Err(r) => {
                            if !r.keep_token {
                                a.drop_token();
                            }
                            a.status = r.text;
                        }
                    }
                }
                Reply::Chats(d) => {
                    self.poll_pending = false;
                    if !self.open {
                        continue;
                    }
                    if let Some(c) = d.contacts {
                        self.contacts = c;
                    }
                    // A pass for the previous selection is dropped.
                    if d.selected == self.selected {
                        if let Some(m) = d.messages {
                            self.messages = m;
                        }
                        self.texts.extend(d.texts);
                        self.notes = d.notes;
                    }
                }
                Reply::Sent(res) => {
                    self.send_busy = false;
                    match res {
                        Ok(t) => {
                            self.input.clear();
                            self.send_note = Some((false, t));
                            self.poll_pending = false;
                            self.poll_now();
                        }
                        Err(t) => self.send_note = Some((true, t)),
                    }
                }
                Reply::OwnCard(c) => self.own_card = c,
                Reply::Tofu(r) => {
                    self.tofu_poll_pending = false;
                    // A reply that comes after the node is closed is dropped.
                    if self.open {
                        self.tofu.offer(r);
                    }
                }
                Reply::Cleared(ik, res) => {
                    self.clear_busy = false;
                    // A reply that comes after the node is closed is dropped.
                    if !self.open {
                        continue;
                    }
                    let shown = self.selected.as_deref() == Some(ik.as_str());
                    match res {
                        Ok(text) => {
                            if shown {
                                // The history is gone: the conversation is emptied at once (the
                                // draft in the field stays), then asked again.
                                self.messages.clear();
                                self.texts.clear();
                                self.notes.clear();
                                self.send_note = Some((false, text.to_owned()));
                            }
                            self.poll_pending = false;
                            self.poll_now();
                        }
                        Err(t) => {
                            if shown {
                                self.send_note = Some((true, t));
                            }
                        }
                    }
                }
                Reply::ContactRemoved(ik, res) => {
                    self.remove_busy = false;
                    // A reply that comes after the node is closed is dropped.
                    if !self.open {
                        continue;
                    }
                    match res {
                        Ok(text) => {
                            // The contact is gone: out of the list at once, the selection and
                            // the conversation dropped, then the list asked again.
                            self.contacts.retain(|(row, _)| row.ik != ik);
                            if self.selected.as_deref() == Some(ik.as_str()) {
                                self.selected = None;
                                self.confirm_clear = None;
                                self.clear_conversation();
                            }
                            self.say(false, text.to_owned());
                        }
                        Err(t) => self.say(true, t),
                    }
                    self.poll_pending = false;
                    self.poll_now();
                }
                Reply::TofuAnswered(delivered) => {
                    // The dialog is closed; the contacts and the next request are asked again.
                    self.tofu.finish(delivered);
                    if self.open {
                        self.poll_pending = false;
                        self.poll_now();
                        self.tofu_poll_pending = false;
                        self.tofu_poll_now();
                    }
                }
            }
        }
    }

    /// The one-time screen of the recovery phrase: no copy button, labels are not selectable.
    fn mnemonic_screen(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new(MNEMONIC_TITLE).strong());
        ui.add_space(8.0);
        ui.label(RichText::new(MNEMONIC_WARNING).strong());
        ui.label(MNEMONIC_SHOWN_ONCE);
        ui.add_space(8.0);
        // Task 283: the lines of the one buffer built on the reply; nothing is formatted here.
        if let Some(text) = &self.mnemonic {
            for line in text.lines() {
                ui.add(egui::Label::new(RichText::new(line).monospace()).selectable(false));
            }
        }
        ui.add_space(8.0);
        if ui.add(primary(MNEMONIC_SAVED_BUTTON)).clicked() {
            // Task 283: `Zeroizing` wipes the buffer (`zeroize`) as it is dropped.
            self.mnemonic = None;
        }
    }

    /// The panel of the contacts (only on the chats screen): the title and the scrolling list;
    /// each row is the name, "Remove" on the right (task 266, R62) and the time of the last
    /// message (empty when there is none). Task 266 (R62): "Add contact" is only on the profile
    /// screen.
    fn contacts_panel(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new(CONTACTS_TITLE).color(MUTED));
        ui.add_space(8.0);
        let mut picked: Option<String> = None;
        let mut remove: Option<String> = None;
        let removable =
            self.connected && !self.remove_busy && self.confirm_remove_contact.is_none();
        egui::ScrollArea::vertical()
            .id_salt("contacts")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for (row, last) in &self.contacts {
                    let on = self.selected.as_deref() == Some(row.ik.as_str());
                    let mut text = RichText::new(&row.label).color(INK);
                    if on {
                        text = text.strong();
                    }
                    ui.horizontal(|ui| {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .add_enabled(
                                    removable,
                                    egui::Button::new(REMOVE_CONTACT_BUTTON)
                                        .min_size(egui::vec2(0.0, CONTROL_HEIGHT)),
                                )
                                .clicked()
                            {
                                remove = Some(row.ik.clone());
                            }
                            let resp = ui.add(
                                egui::Button::new(text)
                                    .fill(if on { BLUE2 } else { PAPER })
                                    .min_size(egui::vec2(ui.available_width(), CONTROL_HEIGHT)),
                            );
                            if resp.clicked() && !on {
                                picked = Some(row.ik.clone());
                            }
                        });
                    });
                    if !last.is_empty() {
                        ui.label(RichText::new(last).small().color(MUTED));
                    }
                }
            });
        if remove.is_some() {
            self.confirm_remove_contact = remove;
        }
        self.confirm_remove_contact_dialog(ui);
        if let Some(ik) = picked {
            self.selected = Some(ik);
            self.confirm_clear = None;
            self.clear_conversation();
            self.poll_pending = false;
            self.poll_now();
        }
    }

    /// The "Add contact" dialog (`ui_chat.AddContactDialog.show`, ui_chat.py:1023): the card
    /// field, "Check card" (`card_import_prepare`), the safety number, the name and "Confirm"
    /// (`card_import_confirm`), "Cancel". Editing the card after a check drops the token.
    fn add_contact_dialog(&mut self, ui: &mut egui::Ui) {
        let open = self.open;
        let connected = self.connected;
        let Some(a) = &mut self.add else {
            return;
        };
        let mut check = false;
        let mut confirm = false;
        let mut cancel = false;
        let modal = egui::Modal::new(egui::Id::unique("add_contact")).show(ui.ctx(), |ui| {
            ui.set_max_width(FORM_WIDTH);
            ui.label(RichText::new(ADD_CONTACT_TITLE).strong());
            ui.add_space(8.0);
            ui.label(CARD_LABEL);
            let card = ui.add_enabled(
                !a.busy,
                egui::TextEdit::multiline(&mut a.card)
                    .desired_rows(6)
                    .desired_width(f32::INFINITY)
                    .font(egui::TextStyle::Monospace),
            );
            if card.changed() && a.token.is_some() {
                a.drop_token();
                a.status = ERR_CHECK_AGAIN.to_owned();
            }
            check = ui
                .add_enabled(
                    connected && !a.busy,
                    sized(egui::Button::new(CHECK_CARD_BUTTON)),
                )
                .clicked();
            ui.add_space(4.0);
            ui.label(SAFETY_LABEL);
            ui.label(
                RichText::new(a.safety.as_deref().unwrap_or(NO_VALUE))
                    .monospace()
                    .strong(),
            );
            ui.add_space(4.0);
            let checked = a.token.is_some();
            ui.horizontal(|ui| {
                ui.label(NAME_LABEL);
                ui.add_enabled(
                    checked && !a.busy,
                    egui::TextEdit::singleline(&mut a.name).frame(field_frame()),
                );
            });
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                confirm = ui
                    .add_enabled(connected && checked && !a.busy, primary(CONFIRM_BUTTON))
                    .clicked();
                cancel = ui.button(CANCEL_BUTTON).clicked();
            });
            if !a.status.is_empty() {
                ui.label(RichText::new(&a.status).color(MUTED));
            }
        });
        if cancel || modal.should_close() {
            // `AddContactDialog.cancel`: nothing is saved, the fields are cleared.
            a.clear();
            self.add = None;
            return;
        }
        if check {
            // `AddContactDialog.check` (ui_chat.py:1086).
            a.drop_token();
            if !open {
                a.status = MSG_OPEN_NODE_FIRST.to_owned();
                return;
            }
            match prepare_card_text(&a.card) {
                Err(t) => a.status = t.to_owned(),
                Ok(card) => {
                    a.busy = true;
                    a.status.clear();
                    let _ = self.tx.send(Request::CardPrepare(card));
                }
            }
        } else if confirm {
            // `AddContactDialog.confirm` (ui_chat.py:1113).
            if !open {
                a.status = MSG_OPEN_NODE_FIRST.to_owned();
                return;
            }
            match prepare_confirm(a.token.as_deref(), &a.name) {
                Err(r) => {
                    if !r.keep_token {
                        a.drop_token();
                    }
                    a.status = r.text;
                }
                Ok((token, name)) => {
                    a.busy = true;
                    a.status.clear();
                    let _ = self.tx.send(Request::CardConfirm(token, name));
                }
            }
        }
    }

    /// One bubble: own on the right (`BLUE2`), incoming on the left (`WASH`). Task 266: the line
    /// "author · time" above the text (`ChatItem::header`); the status of an own message below.
    fn bubble(ui: &mut egui::Ui, item: &ChatItem) {
        let width = ui.available_width();
        let layout = if item.own {
            egui::Layout::top_down(egui::Align::RIGHT)
        } else {
            egui::Layout::top_down(egui::Align::LEFT)
        };
        ui.with_layout(layout, |ui| {
            // Task 302: own messages sit a little to the left, with their date and status.
            if item.own {
                ui.set_max_width(ui.available_width() - OWN_MESSAGE_INSET);
            }
            ui.label(RichText::new(&item.header).small().color(MUTED));
            let fill = if item.own { BLUE2 } else { WASH };
            egui::Frame::new()
                .fill(fill)
                .stroke(egui::Stroke::new(1.0, LINE))
                .corner_radius(egui::CornerRadius::same(8))
                .inner_margin(egui::Margin::symmetric(10, 6))
                .show(ui, |ui| {
                    ui.set_max_width(width * 0.7);
                    let color = if item.has_text { INK } else { MUTED };
                    ui.label(RichText::new(&item.text).color(color));
                });
            if !item.status.is_empty() {
                ui.label(RichText::new(&item.status).small().color(MUTED));
            }
        });
        ui.add_space(4.0);
    }

    /// The name of the selected contact as in the list of contacts (its short IK when it is not
    /// in the list yet).
    fn selected_name(&self) -> String {
        let Some(ik) = self.selected.as_deref() else {
            return NO_VALUE.to_owned();
        };
        self.contacts
            .iter()
            .find(|(row, _)| row.ik == ik)
            .map_or_else(|| short_ik(ik), |(row, _)| row.label.clone())
    }

    /// Task 266: the confirmation of "Delete chat": the text of `delete_chat_prompt`, "Delete"
    /// (`clear_messages`) and "Cancel". It closes by a button or by Escape (as "Cancel").
    fn confirm_clear_dialog(&mut self, ui: &mut egui::Ui) {
        let Some(ik) = self.confirm_clear.clone() else {
            return;
        };
        let name = self.selected_name();
        let ready = self.connected && !self.clear_busy;
        let mut confirm = false;
        let mut cancel = false;
        let modal = egui::Modal::new(egui::Id::unique("confirm_clear")).show(ui.ctx(), |ui| {
            ui.set_max_width(FORM_WIDTH);
            ui.label(RichText::new(DELETE_CHAT_TITLE).strong());
            ui.add_space(8.0);
            ui.label(delete_chat_prompt(&name));
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                confirm = ui
                    .add_enabled(
                        ready,
                        sized(
                            egui::Button::new(
                                RichText::new(DELETE_CHAT_CONFIRM).color(Color32::WHITE),
                            )
                            .fill(RED)
                            .stroke(egui::Stroke::new(1.0, RED)),
                        ),
                    )
                    .clicked();
                cancel = ui.add(sized(egui::Button::new(CANCEL_BUTTON))).clicked();
            });
        });
        if confirm {
            self.confirm_clear = None;
            self.clear_busy = true;
            self.send_note = None;
            let _ = self.tx.send(Request::ClearMessages(ik));
        } else if cancel || modal.should_close() {
            self.confirm_clear = None;
        }
    }

    /// Task 266 (R62): the confirmation of "Remove" on a contact: the text of
    /// `remove_contact_prompt`, "Remove" (red, `remove_contact`) and "Cancel". It closes by a
    /// button or by Escape (as "Cancel").
    fn confirm_remove_contact_dialog(&mut self, ui: &mut egui::Ui) {
        let Some(ik) = self.confirm_remove_contact.clone() else {
            return;
        };
        let name = self
            .contacts
            .iter()
            .find(|(row, _)| row.ik == ik)
            .map_or_else(|| short_ik(&ik), |(row, _)| row.label.clone());
        let ready = self.connected && !self.remove_busy;
        let mut confirm = false;
        let mut cancel = false;
        let modal =
            egui::Modal::new(egui::Id::unique("confirm_remove_contact")).show(ui.ctx(), |ui| {
                ui.set_max_width(FORM_WIDTH);
                ui.label(RichText::new(REMOVE_CONTACT_TITLE).strong());
                ui.add_space(8.0);
                ui.label(remove_contact_prompt(&name));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    confirm = ui
                        .add_enabled(
                            ready,
                            sized(
                                egui::Button::new(
                                    RichText::new(REMOVE_CONTACT_CONFIRM).color(Color32::WHITE),
                                )
                                .fill(RED)
                                .stroke(egui::Stroke::new(1.0, RED)),
                            ),
                        )
                        .clicked();
                    cancel = ui.add(sized(egui::Button::new(CANCEL_BUTTON))).clicked();
                });
            });
        if confirm {
            self.confirm_remove_contact = None;
            self.remove_busy = true;
            self.message = None;
            let _ = self.tx.send(Request::RemoveContact(ik));
        } else if cancel || modal.should_close() {
            self.confirm_remove_contact = None;
        }
    }

    /// The conversation of the selected contact with the input line at the bottom.
    fn conversation(&mut self, ui: &mut egui::Ui) {
        // Task 266: the title with the name of the contact and "Delete chat" on the right.
        let name = self.selected_name();
        ui.horizontal(|ui| {
            ui.label(RichText::new(CHAT_TITLE).color(MUTED));
            ui.label(RichText::new(&name).strong().color(INK));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let can_clear = self.connected && !self.clear_busy && self.confirm_clear.is_none();
                if ui
                    .add_enabled(can_clear, egui::Button::new(DELETE_CHAT_BUTTON))
                    .clicked()
                {
                    self.confirm_clear.clone_from(&self.selected);
                }
            });
        });
        self.confirm_clear_dialog(ui);
        ui.add_space(4.0);
        let mut send = false;
        egui::Panel::bottom("composer")
            .frame(egui::Frame::new().fill(PAPER))
            .show(ui, |ui| {
                ui.add_space(6.0);
                for n in &self.notes {
                    ui.label(RichText::new(n).color(MUTED));
                }
                if let Some((err, t)) = &self.send_note {
                    ui.label(RichText::new(t).color(if *err { RED } else { GREEN }));
                }
                // Task 266 (R60, the layout `.compose`): the field and the round send button
                // inside one frame at least `CHAT_INPUT_HEIGHT` high.
                compose_frame().show(ui, |ui| {
                    ui.set_min_height(CHAT_INPUT_HEIGHT - 2.0 * COMPOSE_MARGIN_Y - 2.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = COMPOSE_GAP;
                        let (w, _) = composer_widths(ui.available_width(), COMPOSE_GAP);
                        let edit = ui.add(
                            egui::TextEdit::singleline(&mut self.input)
                                .desired_width(w)
                                .frame(egui::Frame::NONE)
                                .align(egui::Align2::LEFT_CENTER)
                                .min_size(egui::vec2(0.0, SEND_BUTTON_SIZE)),
                        );
                        let enter =
                            edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        let clicked = send_button(ui, self.connected && !self.send_busy).clicked();
                        send = (enter || clicked) && self.connected && !self.send_busy;
                        if enter {
                            edit.request_focus();
                        }
                    });
                });
                ui.add_space(6.0);
            });
        egui::ScrollArea::vertical()
            .id_salt("thread")
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show(ui, |ui| {
                for item in layout_items_named(&self.messages, &self.texts, 0, &name) {
                    Self::bubble(ui, &item);
                }
            });
        if send {
            let Some(ik) = self.selected.clone() else {
                self.send_note = Some((true, ERR_NO_CONTACT.to_owned()));
                return;
            };
            match prepare_send_text(&self.input) {
                Err(t) => self.send_note = Some((true, t)),
                Ok(text) => {
                    self.send_busy = true;
                    self.send_note = None;
                    let _ = self.tx.send(Request::Send(ik, text));
                }
            }
        }
    }

    /// The chats screen (the right part): the status and the conversation of the selected
    /// contact. Task 266: the own card is not shown here (it is on the profile screen, task 265);
    /// by the owner's decision (R60) the node is not closed from this screen: "Close" stays in
    /// the row of the open node on the node screen (and closing the window closes the node).
    fn chats_screen(&mut self, ui: &mut egui::Ui) {
        if let Some(m) = &self.message {
            let color = if self.message_error { RED } else { GREEN };
            self.message_label(ui, m, color);
            ui.add_space(8.0);
        }
        if self.selected.is_some() {
            self.conversation(ui);
        }
    }

    fn password_field(&mut self, ui: &mut egui::Ui, ready: bool) -> bool {
        ui.label(RichText::new(PASSWORD_LABEL).color(MUTED));
        let id = egui::Id::unique(ID_PASSWORD);
        no_undo(ui.ctx(), id);
        let edit = ui.add_enabled(
            ready,
            egui::TextEdit::singleline(&mut *self.password)
                .id(id)
                .password(true)
                .desired_width(f32::INFINITY)
                .frame(field_frame())
                .min_size(egui::vec2(0.0, FIELD_HEIGHT)),
        );
        edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
    }

    /// The full path of the chosen node, shown as text only: the start screen does not accept typed input.
    fn folder_label(&self, ui: &mut egui::Ui) {
        field_frame().show(ui, |ui| {
            // The path field spans the full column: its outer right edge (the frame margin included)
            // lines up with the Remove button and the Browse button (task 300).
            ui.set_width(ui.available_width());
            // Task 264: the path field is shorter than the input fields (owner's request).
            ui.set_min_height(FIELD_HEIGHT - 8.0);
            ui.add(egui::Label::new(RichText::new(&self.folder).monospace()).wrap());
        });
    }

    fn browse_button(&mut self, ui: &mut egui::Ui, label: &str, ready: bool) {
        let browse = sized(egui::Button::new(label));
        if ui.add_enabled(ready, browse).clicked() {
            pick_folder(self.browse_tx.clone(), self.ctx.clone());
        }
    }

    fn choose_screen(&mut self, ui: &mut egui::Ui, ready: bool) {
        if let Some(w) = self.list_warning {
            ui.label(RichText::new(w).color(MUTED));
            ui.add_space(8.0);
        }
        let mut picked: Option<String> = None;
        let mut remove: Option<String> = None;
        let mut close_requested = false;
        let removable = can_remove(self.open, self.busy);
        for row in &self.rows {
            let selected = row.folder == self.folder;
            // The start screen shows only the node name; the full path is shown in the field below.
            let text = row.name.clone();
            ui.horizontal(|ui| {
                // Full column width, so the Remove button sits at the right edge of the path field.
                ui.set_width(ui.available_width());
                // The status icon: online when the node is open or its store file is there, offline otherwise.
                let is_open = self.open_folder.as_deref() == Some(row.folder.as_str());
                // The status follows the node's state in the window: online only when it is open.
                let online = is_open;
                let icon = if online {
                    self.icons.online.clone()
                } else {
                    self.icons.offline.clone()
                };
                if let Some(t) = icon {
                    ui.add(egui::Image::new(&t).fit_to_exact_size(egui::vec2(16.0, 16.0)));
                }
                if ui.selectable_label(selected, text).clicked() {
                    picked = Some(row.folder.clone());
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add_enabled(removable, sized(egui::Button::new(REMOVE_ROW)))
                        .clicked()
                    {
                        remove = Some(row.folder.clone());
                    }
                    // The open node is closed from its own row, to the left of "Remove".
                    if is_open
                        && ui
                            .add_enabled(
                                self.connected && !self.busy,
                                sized(egui::Button::new(CLOSE_BUTTON)),
                            )
                            .clicked()
                    {
                        close_requested = true;
                    }
                });
            });
        }
        if close_requested {
            self.busy = true;
            self.message = None;
            let _ = self.tx.send(Request::Close);
        }
        if let Some(f) = picked {
            self.folder = f;
        }
        if remove.is_some() {
            self.confirm_remove = remove;
        }
        self.confirm_remove_dialog(ui);
        ui.add_space(8.0);
        self.folder_label(ui);
        ui.add_space(8.0);
        // Row under the field: four buttons of one width that fill the column, so the gaps are equal
        // and Browse ends at the same right edge as Remove and the path field (task 300).
        ui.horizontal(|ui| {
            let gap = ui.spacing().item_spacing.x;
            let bw = (ui.available_width() - 3.0 * gap) / 4.0;
            let size = egui::vec2(bw, CONTROL_HEIGHT);
            // A node that is open cannot be opened again: the Open button is inactive.
            let can_open = ready && !self.open && path_of(&self.folder).is_some();
            if ui
                .add_enabled(can_open, primary(OPEN_BUTTON).min_size(size))
                .clicked()
            {
                self.step = Step::OpenPassword;
                self.message = None;
                wipe_text(&mut self.password);
            }
            if ui
                .add_enabled(ready, egui::Button::new(CHOOSER_CREATE).min_size(size))
                .clicked()
            {
                self.step = Step::Create;
                self.message = None;
                wipe_text(&mut self.password);
                wipe_text(&mut self.password_again);
            }
            // Task 255: myrtana_app.RecoveryTab (tools\myrtana_app.py:810, 822): the restore
            // button only while no node is open.
            if ui
                .add_enabled(
                    ready && !self.open,
                    egui::Button::new(RESTORE_ENTRY_BUTTON).min_size(size),
                )
                .clicked()
            {
                self.step = Step::Restore;
                self.message = None;
                wipe_text(&mut self.password);
                wipe_text(&mut self.restore_words);
            }
            if ui
                .add_enabled(ready, egui::Button::new(BROWSE_BUTTON).min_size(size))
                .clicked()
            {
                pick_folder(self.browse_tx.clone(), self.ctx.clone());
            }
        });
        ui.add_space(8.0);
    }

    /// Task 307 (layout: ui\\myrtana-connect-button.html): the first tab «Tor»: the heading, the status
    /// (circle and text), the blue "Connect to Tor", the secondary "Get Bridges" and the hint.
    fn tor_screen(&mut self, ui: &mut egui::Ui) {
        self.poll_tor();
        let busy = self.tor_state == TorState::Checking;
        ui.label(RichText::new(CONNECT_TOR_HEADING).strong().size(18.0));
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let icon = if self.tor_state == TorState::Connected {
                self.icons.tor_online.clone()
            } else {
                self.icons.tor_offline.clone()
            };
            if let Some(t) = icon {
                ui.add(egui::Image::new(&t).fit_to_exact_size(egui::vec2(16.0, 16.0)));
            }
            ui.label(
                RichText::new(tor_status_line(self.tor_state, self.bridges_count)).color(MUTED),
            );
        });
        ui.add_space(18.0);
        // Task 307 (owner): the two buttons in one row, the size of the general style.
        let gap = ui.spacing().item_spacing.x;
        let bw = (ui.available_width() - gap) / 2.0;
        let size = egui::vec2(bw, CONTROL_HEIGHT);
        ui.horizontal(|ui| {
            if ui
                .add_enabled(
                    tor_connect_enabled(busy),
                    primary(CONNECT_TOR_BUTTON).min_size(size),
                )
                .clicked()
            {
                self.start_tor_connect(ui.ctx());
            }
            if second_button_is_disconnect(self.tor_state) {
                // Task 307 (owner): the red «Disconnect» closes the open node with its chats, and the
                // status goes back to «not connected» («Get Bridges» comes back).
                let red = egui::Button::new(
                    RichText::new(DISCONNECT_TOR_BUTTON).color(egui::Color32::WHITE),
                )
                .fill(RED)
                .min_size(size);
                if ui.add(red).clicked() {
                    if self.open && !self.busy {
                        self.busy = true;
                        self.message = None;
                        let _ = self.tx.send(Request::Close);
                    }
                    self.tor_state = TorState::NotConnected;
                }
            } else if ui
                .add(sized(egui::Button::new(GET_BRIDGES_BUTTON)).min_size(size))
                .clicked()
            {
                self.bridges_window_open = true;
            }
        });
        ui.add_space(10.0);
        // Task 307 (owner): without bridges on this PC the tab asks to set them first.
        let hint = if !self.bridges_present && !busy {
            TOR_SET_BRIDGES_HINT
        } else {
            tor_hint(self.tor_state)
        };
        ui.label(RichText::new(hint).color(MUTED));
        ui.add_space(12.0);
        ui.label(RichText::new(BRIDGES_EXPLAIN).color(MUTED));
        ui.add_space(6.0);
        ui.label(RichText::new(TOR_ATTRIBUTION_LINE).color(MUTED).small());
        if busy {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(500));
        }
    }

    /// Task 307: the separate «Get Bridges» window: the link, the field of the bridge lines, "Save",
    /// "Check Tor connection" and "Close". The lines are never shown back or logged.
    fn bridges_window(&mut self, ctx: &egui::Context) {
        if !self.bridges_window_open {
            return;
        }
        ctx.show_viewport_immediate(
            egui::ViewportId::from_hash_of("myrtana-get-bridges"),
            egui::ViewportBuilder::default()
                .with_title(BRIDGES_TITLE)
                .with_inner_size([520.0, 380.0]),
            |ctx, _class| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    self.bridges_form(ui);
                });
                if ctx.input(|i| i.viewport().close_requested()) {
                    self.bridges_window_open = false;
                }
            },
        );
    }

    fn bridges_form(&mut self, ui: &mut egui::Ui) {
        self.poll_tor();
        ui.label(RichText::new(BRIDGES_TITLE).strong());
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(BRIDGES_HINT);
            if ui.link(BRIDGES_URL).clicked() {
                open_in_browser(BRIDGES_URL);
            }
        });
        ui.add(
            egui::TextEdit::multiline(&mut self.bridges_text)
                .desired_rows(4)
                .desired_width(f32::INFINITY),
        );
        // Task 307 (owner, 2026-12-16): the lines are checked while they are typed. The error names
        // the line number, never the text of the line.
        match myrtana_tor::bridges::parse_bridges(&self.bridges_text) {
            Ok(list) if list.is_empty() => {
                ui.label(RichText::new(BRIDGES_ENTER_HINT).color(MUTED));
            }
            Ok(list) => {
                ui.label(
                    RichText::new(format!("{} {}", list.len(), BRIDGES_LINES_OK)).color(GREEN),
                );
            }
            Err(e) => {
                ui.label(RichText::new(e.to_string()).color(RED));
            }
        }
        ui.horizontal(|ui| {
            if ui.button(SAVE_BRIDGES_BUTTON).clicked() {
                let exe_dir = std::env::current_exe()
                    .ok()
                    .and_then(|e| e.parent().map(std::path::Path::to_path_buf));
                let result = myrtana_tor::bridges::save_bridges_with(
                    &|k| std::env::var_os(k),
                    exe_dir.as_deref(),
                    &self.bridges_text,
                );
                match result {
                    Ok(()) => {
                        wipe_text(&mut self.bridges_text);
                        self.bridges_present = bridges_saved();
                        self.bridges_count = saved_bridges_count();
                        self.bridges_message = Some(BRIDGES_SAVED.to_owned());
                    }
                    Err(e) => self.bridges_message = Some(e.to_string()),
                }
            }
            // Task 307 (owner): «Check Tor» is not in the bridges window; it is on the Tor tab.
            if ui.button(CLOSE_BUTTON).clicked() {
                self.bridges_window_open = false;
            }
        });
        if let Some(m) = &self.bridges_message {
            ui.label(m.as_str());
        }
    }

    /// Task 307: takes the result of a running check. A connected Tor moves the window from the
    /// Tor tab to the node entry; a later loss of the connection only changes the status.
    fn poll_tor(&mut self) {
        let Some(rx) = &self.tor_rx else {
            return;
        };
        if let Ok(connected) = rx.try_recv() {
            self.tor_state = if connected {
                TorState::Connected
            } else {
                TorState::NotConnected
            };
            self.tor_rx = None;
            if enter_node_on(self.tor_state) && self.view == MenuItem::Tor {
                self.view = MenuItem::Node;
            }
        }
    }

    /// Task 307: "Connect to Tor": without bridges first; if that fails and bridges are saved, with
    /// them. The result is checked the same way as a check.
    fn start_tor_connect(&mut self, ctx: &egui::Context) {
        let (tx, rx) = std::sync::mpsc::channel();
        let ctx_done = ctx.clone();
        // Task 307 (owner): with saved bridges the check goes through them; without bridges it runs
        // directly, and a failure tells the user to set bridges (the status line).
        let use_bridges = bridges_saved();
        std::thread::spawn(move || {
            let connected = myrtana_tor::check::check_tor_with(None, use_bridges);
            let _ = tx.send(connected);
            ctx_done.request_repaint();
        });
        self.tor_rx = Some(rx);
        self.tor_state = TorState::Checking;
    }

    /// Task 255: `ui_mnemonic.RestoreScreen` (ui_mnemonic.py:220-305): the 12 words, the new
    /// password, "Restore"; `restore_node` goes to the worker thread. The words field gives
    /// nothing to the clipboard: the copy and cut events are dropped while this screen is shown.
    fn restore_screen(&mut self, ui: &mut egui::Ui, ready: bool) {
        ui.input_mut(|i| {
            i.events
                .retain(|e| !matches!(e, egui::Event::Copy | egui::Event::Cut))
        });
        ui.label(RichText::new(RESTORE_TITLE).strong());
        ui.add_space(8.0);
        // Task 263: the folder of the restored node, as on the create screen (the read-only
        // path and the folder dialog).
        self.folder_label(ui);
        self.browse_button(ui, BROWSE_BUTTON, ready);
        ui.add_space(8.0);
        ui.label(RichText::new(RESTORE_WORDS_LABEL).color(MUTED));
        let words_id = egui::Id::unique(ID_RESTORE_WORDS);
        no_undo(ui.ctx(), words_id);
        ui.add_enabled(
            ready,
            egui::TextEdit::multiline(&mut *self.restore_words)
                .id(words_id)
                .desired_rows(4)
                .desired_width(f32::INFINITY)
                .frame(field_frame()),
        );
        ui.add_space(8.0);
        ui.label(RichText::new(RESTORE_PASSWORD_LABEL).color(MUTED));
        let pw_id = egui::Id::unique(ID_RESTORE_PASSWORD);
        no_undo(ui.ctx(), pw_id);
        let edit = ui.add_enabled(
            ready,
            egui::TextEdit::singleline(&mut *self.password)
                .id(pw_id)
                .password(true)
                .desired_width(f32::INFINITY)
                .frame(field_frame())
                .min_size(egui::vec2(0.0, FIELD_HEIGHT)),
        );
        let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        ui.add_space(8.0);
        let mut back = false;
        let mut go = enter;
        ui.horizontal(|ui| {
            go |= ui.add_enabled(ready, primary(RESTORE_BUTTON)).clicked();
            back = ui
                .add_enabled(ready, egui::Button::new(CANCEL_BUTTON))
                .clicked();
        });
        if back {
            wipe_text(&mut self.password);
            wipe_text(&mut self.restore_words);
            self.step = Step::Choose;
            self.message = None;
        } else if go && ready {
            match restore_folder_check(&self.folder)
                .and_then(|()| prepare_restore(&self.restore_words, &self.password))
            {
                Err(t) => self.say(true, t.to_owned()),
                Ok(mnemonic) => {
                    let mnemonic = Zeroizing::new(mnemonic);
                    let pw = take_secret(&mut self.password);
                    // The words stay in the field until the reply (as `RestoreScreen`): on an
                    // error they can be corrected; on success they are wiped.
                    // Task 263 (R56): the chosen folder goes as `store_path`; after the success
                    // the window opens the node from it. Without a folder the core uses its own
                    // store path, the folder of `default_store_folder` (R53).
                    let folder = path_of(&self.folder);
                    self.pending_folder = folder
                        .clone()
                        .or_else(|| path_of(&default_store_folder(|k| std::env::var(k).ok())));
                    self.busy = true;
                    self.say(false, RESTORE_BUSY.to_owned());
                    let _ = self.tx.send(Request::Restore(pw, mnemonic, folder));
                }
            }
        }
    }

    /// The confirmation of "Remove from list": only the entry of `nodes.json` is removed.
    fn confirm_remove_dialog(&mut self, ui: &mut egui::Ui) {
        let Some(folder) = self.confirm_remove.clone() else {
            return;
        };
        let Some(row) = self.rows.iter().find(|r| r.folder == folder) else {
            self.confirm_remove = None;
            return;
        };
        let store_file = std::path::Path::new(&folder).join(myrtana_window::STORE_FILE_NAME);
        let prompt = remove_prompt(&row.name, &store_file.to_string_lossy());
        let mut yes = false;
        let mut no = false;
        egui::Modal::new(egui::Id::unique("confirm_remove")).show(ui.ctx(), |ui| {
            ui.set_max_width(FORM_WIDTH);
            ui.label(RichText::new(REMOVE_TITLE).strong());
            ui.add_space(8.0);
            ui.label(prompt);
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                yes = ui.add(primary(REMOVE_BUTTON)).clicked();
                no = ui.button(CANCEL_BUTTON).clicked();
            });
        });
        if yes {
            self.confirm_remove = None;
            match forget_node(&self.list_path, &folder) {
                Ok(()) => self.say(false, REMOVED_DONE.to_owned()),
                Err(t) => self.say(true, t.to_owned()),
            }
            self.reload_list();
        } else if no {
            self.confirm_remove = None;
        }
    }

    fn open_password_screen(&mut self, ui: &mut egui::Ui, ready: bool) {
        self.folder_label(ui);
        ui.add_space(8.0);
        let enter = self.password_field(ui, ready);
        ui.add_space(8.0);
        let mut back = false;
        let mut go = enter;
        ui.horizontal(|ui| {
            let open = primary(OPEN_BUTTON);
            go |= ui.add_enabled(ready, open).clicked();
            back = ui
                .add_enabled(ready, egui::Button::new(CANCEL_BUTTON))
                .clicked();
        });
        if back {
            wipe_text(&mut self.password);
            self.step = Step::Choose;
            self.message = None;
        } else if go && ready {
            if self.password.is_empty() {
                self.say(true, ERR_PASSWORD_EMPTY.to_owned());
            } else {
                let pw = take_secret(&mut self.password);
                let folder = path_of(&self.folder);
                self.pending_folder.clone_from(&folder);
                self.busy = true;
                self.say(false, OPEN_BUSY.to_owned());
                let _ = self.tx.send(Request::Open(pw, folder));
            }
        }
    }

    fn create_screen(&mut self, ui: &mut egui::Ui, ready: bool) {
        self.folder_label(ui);
        self.browse_button(ui, FOLDER_BUTTON, ready);
        ui.add_space(8.0);
        let mut enter = self.password_field(ui, ready);
        ui.label(RichText::new(PASSWORD_AGAIN_LABEL).color(MUTED));
        let again_id = egui::Id::unique(ID_PASSWORD_AGAIN);
        no_undo(ui.ctx(), again_id);
        let edit2 = ui.add_enabled(
            ready,
            egui::TextEdit::singleline(&mut *self.password_again)
                .id(again_id)
                .password(true)
                .desired_width(f32::INFINITY)
                .frame(field_frame())
                .min_size(egui::vec2(0.0, FIELD_HEIGHT)),
        );
        enter |= edit2.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        ui.label(RichText::new(CREATE_HINT).color(MUTED));
        ui.add_space(8.0);
        let mut back = false;
        let mut go = enter;
        ui.horizontal(|ui| {
            let create = primary(CREATE_BUTTON);
            go |= ui.add_enabled(ready, create).clicked();
            back = ui
                .add_enabled(ready, egui::Button::new(CANCEL_BUTTON))
                .clicked();
        });
        if back {
            wipe_text(&mut self.password);
            wipe_text(&mut self.password_again);
            self.step = Step::Choose;
            self.message = None;
        } else if go && ready {
            match validate_new_password(&self.password, &self.password_again) {
                Err(t) => self.say(true, t.to_owned()),
                Ok(()) => {
                    let pw = take_secret(&mut self.password);
                    wipe_text(&mut self.password_again);
                    let folder = path_of(&self.folder);
                    self.pending_folder.clone_from(&folder);
                    self.busy = true;
                    self.say(false, CREATE_BUSY.to_owned());
                    let _ = self.tx.send(Request::Create(pw, folder));
                }
            }
        }
    }

    /// The form column: at most `FORM_WIDTH` wide, scrolls on its own.
    fn screen(&mut self, ui: &mut egui::Ui) {
        // The contacts item shows the chats screen; the node item shows the choice screen,
        // where the open node is marked and can be closed.
        if self.chats() {
            self.chats_screen(ui);
            return;
        }
        if self.profile() {
            self.profile_screen(ui);
            return;
        }
        if self.view == MenuItem::About {
            self.about_screen(ui);
            return;
        }
        if self.view == MenuItem::Tor {
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.set_max_width(FORM_WIDTH.min(ui.available_width()));
                    self.tor_screen(ui);
                });
            return;
        }
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_max_width(FORM_WIDTH.min(ui.available_width()));
                if self.mnemonic.is_some() {
                    self.mnemonic_screen(ui);
                    return;
                }
                let ready = self.connected && !self.busy;
                match self.step {
                    Step::Choose => self.choose_screen(ui, ready),
                    Step::OpenPassword => self.open_password_screen(ui, ready),
                    Step::Create => self.create_screen(ui, ready),
                    Step::Restore => self.restore_screen(ui, ready),
                }
                if let Some(m) = &self.message {
                    ui.add_space(8.0);
                    let color = if self.message_error { RED } else { MUTED };
                    self.message_label(ui, m, color);
                }
            });
    }

    /// The strip: the logo and the menu items of `menu_items` (node, contacts, profile).
    /// Contacts needs an open node. "Node" is active on the chooser and on the recovery phrase,
    /// "contacts" on chats, "profile" on the profile screen (task 265).
    fn strip(&mut self, ui: &mut egui::Ui) {
        if let Some(logo) = &self.icons.logo {
            ui.add(egui::Image::new(logo).fit_to_exact_size(egui::vec2(44.0, 44.0)));
            ui.add_space(12.0);
        }
        let shown = if self.chats() {
            MenuItem::Contacts
        } else if self.profile() {
            MenuItem::Profile
        } else if self.view == MenuItem::About {
            MenuItem::About
        } else if matches!(self.view, MenuItem::Tor | MenuItem::Bridges) {
            MenuItem::Tor
        } else {
            MenuItem::Node
        };
        let mut clicked: Option<MenuItem> = None;
        for (i, item) in menu_items().into_iter().enumerate() {
            let active = shown == item;
            let tex = match item {
                // node-online (blue) when the node is open, node-offline (grey) when it is closed.
                MenuItem::Node if self.open => self.icons.online.clone(),
                MenuItem::Node => self.icons.offline.clone(),
                MenuItem::Contacts if active => self.icons.contacts_blue.clone(),
                MenuItem::Contacts => self.icons.contacts_grey.clone(),
                MenuItem::About => self.icons.about.clone(),
                MenuItem::Tor if self.bridges_present => self.icons.rail_tor_plain.clone(),
                MenuItem::Tor => self.icons.rail_tor_offline.clone(),
                MenuItem::Bridges => None,
                // Task 266 (R62): as the node icon, by the state of the node.
                MenuItem::Profile => match profile_icon(self.open) {
                    ProfileIcon::Color => self.icons.profile.clone(),
                    ProfileIcon::Grey => self.icons.profile_grey.clone(),
                },
            };
            if i > 0 {
                ui.add_space(8.0);
            }
            let enabled = menu_item_enabled(item, self.open, self.mnemonic.is_some());
            if menu_item(ui, tex.as_ref(), active, enabled, menu_hint(item)) {
                clicked = Some(item);
            }
        }
        if let Some(item) = clicked {
            self.view = item;
            // Task 265: the own card is asked again on entering the profile screen.
            if item == MenuItem::Profile && self.open {
                let _ = self.tx.send(Request::OwnCard);
            }
        }
    }

    /// Task 297: the About screen (English): the logo, the name and the version, the description,
    /// the links (opened only by a click), the limitations and the third-party components.
    fn about_screen(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical()
            .id_salt("about")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_max_width(FORM_WIDTH.min(ui.available_width()));
                if let Some(logo) = &self.icons.logo {
                    ui.add(egui::Image::new(logo).fit_to_exact_size(egui::vec2(84.0, 84.0)));
                }
                ui.heading("Myrtana");
                ui.label(format!("Version {ABOUT_VERSION}"));
                ui.label(ABOUT_DESCRIPTION);
                ui.add_space(8.0);
                for (caption, url) in ABOUT_LINKS {
                    ui.hyperlink_to(caption, url);
                }
                ui.add_space(12.0);
                ui.label(ABOUT_LICENSE_LINE);
                ui.label(LICENSES_HINT);
                if let Ok(exe) = std::env::current_exe() {
                    let dir = licenses_dir(&exe);
                    ui.label(
                        RichText::new(dir.display().to_string())
                            .monospace()
                            .color(MUTED),
                    );
                    if ui.button(OPEN_FOLDER_BUTTON).clicked() {
                        let _ = std::process::Command::new("explorer").arg(&dir).spawn();
                    }
                    if ui.button(OPEN_LICENSE_BUTTON).clicked() {
                        let file = project_license_path(&exe);
                        let _ = std::process::Command::new("explorer").arg(&file).spawn();
                    }
                }
                ui.add_space(12.0);
                ui.strong("Limitations");
                for line in ABOUT_LIMITS {
                    ui.label(format!("- {line}"));
                }
                ui.add_space(12.0);
                ui.strong("Third-party components");
                for (name, version, license) in ABOUT_THIRD_PARTY {
                    ui.label(format!("{name} {version}: {license}"));
                }
                ui.add_space(6.0);
                ui.label(TOR_TRADEMARK_LINE);
                ui.label(TOR_NOT_ENDORSED_LINE);
                ui.hyperlink_to(TOR_PROJECT_URL, TOR_PROJECT_URL);
            });
    }

    /// Task 265: the profile screen: the title and the caption of `ui_card.py`, the own card
    /// (`own_card`) or `MSG_OPEN_NODE_FIRST` without an open node, and "Add contact" (the dialog
    /// of the contacts screen, task 253), available only with an open node.
    fn profile_screen(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical()
            .id_salt("profile")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_max_width(FORM_WIDTH.min(ui.available_width()));
                ui.label(RichText::new(CARD_TITLE).strong());
                ui.add_space(8.0);
                ui.label(RichText::new(CARD_HINT).color(MUTED));
                ui.add_space(8.0);
                let card = profile_card_text(self.open, self.own_card.as_deref());
                match card {
                    Some(t) if self.open => {
                        field_frame().show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.add(
                                egui::Label::new(RichText::new(t).monospace().color(INK)).wrap(),
                            );
                        });
                    }
                    Some(t) => {
                        ui.label(RichText::new(t).color(MUTED));
                    }
                    None => {}
                }
                // Task 301: the card goes to the clipboard as text.
                if let Some(t) = card
                    && ui.add(sized(egui::Button::new(COPY_BUTTON))).clicked()
                {
                    ui.ctx().copy_text(t.to_owned());
                    self.say(false, COPIED_DONE.to_owned());
                }
                ui.add_space(8.0);
                if ui
                    .add_enabled(
                        self.connected && profile_add_enabled(self.open),
                        sized(egui::Button::new(ADD_CONTACT_BUTTON)),
                    )
                    .clicked()
                    && self.add.is_none()
                {
                    self.add = Some(AddContact::default());
                }
                if let Some(m) = &self.message {
                    ui.add_space(8.0);
                    let color = if self.message_error { RED } else { GREEN };
                    self.message_label(ui, m, color);
                }
            });
        self.add_contact_dialog(ui);
    }
}

/// One menu item: a 46 px button with a 14 px radius. Active: `BLUE2` fill, blue icon and a 3 px
/// bar on the left; inactive: grey icon, `BLUE2` fill on hover; disabled: grey, not clickable.
/// The icon is a monochrome dark PNG, so `Image::tint` sets its color. Returns true when clicked.
fn menu_item(
    ui: &mut egui::Ui,
    tex: Option<&egui::TextureHandle>,
    active: bool,
    enabled: bool,
    hint: Option<&str>,
) -> bool {
    let sense = if enabled {
        egui::Sense::click()
    } else {
        egui::Sense::hover()
    };
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(MENU_BUTTON, MENU_BUTTON), sense);
    let hovered = enabled && resp.hovered();
    if active || hovered {
        ui.painter().rect_filled(rect, MENU_RADIUS, BLUE2);
    }
    if active {
        let bar = egui::Rect::from_center_size(
            egui::pos2(rect.left() - 10.0, rect.center().y),
            egui::vec2(3.0, 24.0),
        );
        ui.painter().rect_filled(bar, 1.5, BLUE);
    }
    if let Some(t) = tex {
        let at = egui::Rect::from_center_size(rect.center(), egui::vec2(ICON_SIZE, ICON_SIZE));
        egui::Image::new(t)
            .fit_to_exact_size(egui::vec2(ICON_SIZE, ICON_SIZE))
            .paint_at(ui, at);
    }
    if let Some(h) = hint {
        resp.clone().on_hover_text(h);
    }
    enabled && resp.clicked()
}

impl eframe::App for App {
    // Task 264: closing the window with a node open closes the node (`close_node`) first.
    // The wait is bounded: if the core does not answer in 5 s, the window closes anyway.
    // Task 280: then the server started by this window is stopped by its PID.
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if myrtana_window::close_on_exit_needed(self.open) {
            let _ = self.tx.send(Request::Close);
            let deadline = Instant::now() + Duration::from_secs(5);
            while let Some(left) = deadline.checked_duration_since(Instant::now()) {
                match self.rx.recv_timeout(left) {
                    Ok(Reply::Closed(_)) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
        stop_own_server(&self.server);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll();
        self.bridges_window(ui.ctx());
        if self.chats() {
            if self.last_poll.elapsed() >= POLL_EVERY {
                self.poll_pending = false;
                self.poll_now();
            }
            ui.request_repaint_after(POLL_EVERY);
        }
        // Task 253b: the TOFU requests are polled while the node is open (not over the phrase).
        if self.open && self.mnemonic.is_none() {
            if self.last_tofu_poll.elapsed() >= POLL_EVERY {
                self.tofu_poll_pending = false;
                self.tofu_poll_now();
            }
            ui.request_repaint_after(POLL_EVERY);
        }
        let small = compact(ui);
        let margin: i8 = if small { 24 } else { 30 };
        egui::Panel::left("strip")
            .exact_size(STRIP_WIDTH)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(STRIP)
                    .stroke(egui::Stroke::new(1.0, LINE))
                    .inner_margin(egui::Margin::symmetric(14, 16)),
            )
            .show(ui, |ui| self.strip(ui));
        if self.chats() {
            egui::Panel::left("contacts_panel")
                .exact_size(if small { 224.0 } else { 300.0 })
                .resizable(false)
                .frame(
                    egui::Frame::new()
                        .fill(PAPER)
                        .stroke(egui::Stroke::new(1.0, LINE))
                        .inner_margin(egui::Margin::same(16)),
                )
                .show(ui, |ui| self.contacts_panel(ui));
        }
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(PAPER).inner_margin(margin))
            .show(ui, |ui| self.screen(ui));
        if self.open && self.mnemonic.is_none() {
            let ctx = ui.ctx().clone();
            self.tofu_dialog(&ctx);
        }
        if self.open && self.mnemonic.is_none() && self.tofu.current().is_none() {
            let ctx = ui.ctx().clone();
            self.restore_hint_dialog(&ctx);
        }
    }
}

/// The window viewport: the minimal size and the window icon (`app-256.png`, if it decodes).
fn window_viewport() -> egui::ViewportBuilder {
    let mut viewport = egui::ViewportBuilder::default().with_min_inner_size([900.0, 600.0]);
    let bytes = include_bytes!("../../../assets/icons/app-256.png");
    if let Ok(img) = image::load_from_memory_with_format(bytes, image::ImageFormat::Png) {
        let img = img.to_rgba8();
        viewport = viewport.with_icon(std::sync::Arc::new(egui::IconData {
            width: img.width(),
            height: img.height(),
            rgba: img.into_raw(),
        }));
    }
    viewport
}

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: window_viewport(),
        ..Default::default()
    };
    eframe::run_native(
        WINDOW_TITLE,
        options,
        Box::new(|cc| {
            apply_style(&cc.egui_ctx);
            Ok(Box::new(App::new(cc)))
        }),
    )
}
