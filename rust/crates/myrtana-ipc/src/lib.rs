//! The local channel of the window and the core (stage 7, task 236, steps 7.1-7.5): the port of
//! `local_ipc.py`, `local_ipc_win.py`, `core_ipc.py` and `core_client.py`.
//!
//!   - [`local_ipc`]: the transport interface ([`LocalListener`]: `accept`; [`LocalConnection`]:
//!     whole messages, the peer of the connection), the channel roles, the SID lists of the
//!     roles, [`open_listener`] / [`connect_client`] for the current platform (step 7.2).
//!   - `pipe_win` (Windows): the named pipe with the SID check of the peer (step 7.3). The
//!     Win32 calls are in `myrtana-memlock` (owner's rule: `unsafe` only there).
//!   - `socket_unix` (Unix): the Unix domain socket, mode `0600`, the user check of the peer by
//!     `SO_PEERCRED` (Linux; `myrtana-memlock::peer_cred`) (step 7.4).
//!   - [`core_ipc`]: the command protocol: JSON messages, the [`Dispatcher`], the window role
//!     check (`FORBIDDEN_ROLE`), the serving loop with the idle watchdog (pre-audit L9), the
//!     client side of one connection (step 7.1).
//!   - [`core_client`]: the core client of the window and of `myrtana-cli`, the bounded call
//!     ([`CALL_TIMEOUT_S`] = 15 s, [`ERR_CORE_BUSY`]) (step 7.5).
//!   - [`json`]: the JSON subset of the protocol (the workspace has no JSON library).
//!
//! Error texts carry no channel name, no socket path, no SID, no user id and no request data:
//! only the operation and, for OS failures, the OS code.

#![forbid(unsafe_code)]

pub mod core_client;
pub mod core_ipc;
pub mod json;
pub mod local_ipc;
#[cfg(windows)]
pub mod pipe_win;
#[cfg(unix)]
pub mod socket_unix;

pub use core_client::{CALL_TIMEOUT_S, CoreClient, DEFAULT_PIPE, ERR_CORE_BUSY, bounded_call};
pub use core_ipc::{
    CODE_BAD_ARG, CODE_BAD_REQUEST, CODE_FORBIDDEN_ROLE, CODE_INTERNAL, CODE_NOT_CONNECTED,
    CODE_UNKNOWN_CMD, CORE_IPC_IDLE_TIMEOUT_S, CORE_IPC_MAX_WAITING, CORE_IPC_SEND_TIMEOUT,
    ClientError, CoreClientConnection, CoreError, DecodeError, Dispatcher, Handler, MAX_REQUEST,
    OthersWaiting, Peer, decode, encode, no_args, peer_is_window, peer_of, send_timeouts, serve,
    serve_connection, serve_connection_with_send_timeout, serve_default, serve_with_send_timeout,
    window_only,
};
pub use json::{Json, Map};
pub use local_ipc::{
    IpcError, LocalConnection, LocalListener, MAX_MESSAGE, ROLE_CHANNEL, ROLE_CORE, ROLE_WINDOW,
    ROLES, Role, SIDS_ENV_PREFIX, allowed_sids_from, allowed_sids_from_env, check_name, check_role,
    check_sids, connect_client, open_listener,
};

#[cfg(test)]
mod tests {
    #[test]
    fn skeleton_builds() {
        assert_eq!(2 + 2, 4);
    }
}
