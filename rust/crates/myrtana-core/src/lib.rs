//! Myrtana core: glue between the crates (the rest arrives in its own stages).
//!
//! - [`ed25519`]: [`CryptoVerifier`], the real `myrtana_wire::Ed25519Verifier` backed by
//!   `myrtana-crypto` (task 192).
//! - [`node`]: the node layer (`node_layer.NodeLayer`): the open store in its own owner thread
//!   (task 238).
//! - [`imports`]: the unfinished card imports (`core_entry.CardImports`, task 238).
//! - [`commands`]: the core state and the window commands of steps 8.1-8.2 (`core_entry.py`):
//!   `open_node`, `create_node`, `close_node`, `restore_node`, `own_card`,
//!   `card_import_prepare`, `card_import_confirm`, `contacts_list`, `tofu_pending`,
//!   `tofu_answer`; the command table for the `myrtana-ipc` dispatcher (task 238).
//! - [`net`]: the network of the open node: the route of the incoming packets, the listener,
//!   the publication with the retries, the second Tor, the timer (task 239).
//!   Since task 240 (step 8.3): the replies RES_BUNDLE / ACK_BUNDLE / ERR_*, the send queue of
//!   the timer with the repeats by the window, the delivery counters, [`CoreState::send`]; the
//!   long Tor starts outside the lock of the network state; the IK seed pinned in memory.
//! - [`tor_factory`]: [`TorNodeFactory`], the working network over `myrtana-tor` (task 239).
//! - [`journal`]: the journal of the security events (`myrtana.protocol`, task 239).
//! - [`contacts_file`]: the encrypted contacts file (`contacts_file.py`) of the window commands
//!   `export_contacts` / `import_contacts` (task 242b).

#![forbid(unsafe_code)]

pub mod commands;
pub mod contacts_file;
pub mod ed25519;
pub mod imports;
pub mod journal;
pub mod net;
pub mod node;
pub mod tor_factory;

pub use commands::{
    CoreState, SendOutcome, SocksHandle, TorFactory, TorHandle, TorStartError, dispatcher, handlers,
};
pub use ed25519::CryptoVerifier;
pub use imports::CardImports;
pub use journal::{Journal, JournalRecord, JournalSink};
pub use net::{CoreOutgoing, DeliveryCounts, NetStatus, OnionPacketSender, PacketSender};
pub use node::{NodeLayer, NodeStores, PasswordStores, PinnedSeed, SharedRandom, StoreAccess};
pub use tor_factory::TorNodeFactory;

#[cfg(test)]
mod tests {
    #[test]
    fn skeleton_builds() {
        assert_eq!(2 + 2, 4);
    }
}
