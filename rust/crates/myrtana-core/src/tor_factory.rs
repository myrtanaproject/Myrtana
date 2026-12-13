//! The working network of the node (task 239): [`TorNodeFactory`], the [`TorFactory`] of the
//! product over `myrtana-tor` (tasks 232-233).
//!
//! - `start(onion_seed)` is `core_entry._default_tor_factory(onion_seed)` + `tor.start()`:
//!   `tor_control.TorNode(onion_seed=..., network=True)` (`myrtana_tor::node::TorNode`, startup
//!   timeout 60 s); the tor executable is `MYRTANA_TOR_PATH` or `tor` from the absolute `PATH`
//!   entries (`myrtana_tor::path::tor_path`), unless [`TorNodeFactory::with_tor_path`] gives one.
//! - `start_socks()` is `_default_socks_factory()` + `socks.start()`: the second tor with only a
//!   SocksPort (`onion_transport.SocksTor(network=True)`, `ControlPort 0`).
//!
//! The SAFECOOKIE client nonces come from the random source of the core state. A failure of
//! either start stops what was started and is a bare [`TorStartError`] (no tor text, no path,
//! no address).

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use myrtana_crypto::Key32;
use myrtana_tor::node::{NodeSeed, STARTUP_TIMEOUT, SocksTor, TorNode};
use myrtana_tor::onion::VIRTUAL_PORT;
use myrtana_tor::safecookie::NONCE_LEN;

use crate::commands::{SocksHandle, TorFactory, TorHandle, TorStartError};
use crate::node::{SharedRandom, fill_random};

/// The working [`TorFactory`]: a [`TorNode`] with the network on for the onion service of the
/// node and a [`SocksTor`] for sending.
pub struct TorNodeFactory {
    rng: SharedRandom,
    tor_path: Option<PathBuf>,
    startup_timeout: Duration,
}

impl fmt::Debug for TorNodeFactory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TorNodeFactory(..)")
    }
}

impl TorNodeFactory {
    /// The factory with the random source `rng` (the SAFECOOKIE client nonces), the tor of
    /// `MYRTANA_TOR_PATH` / `PATH` and the startup timeout of Python (60 s).
    pub fn new(rng: SharedRandom) -> Self {
        TorNodeFactory {
            rng,
            tor_path: None,
            startup_timeout: STARTUP_TIMEOUT,
        }
    }

    /// The tor executable instead of `MYRTANA_TOR_PATH` / `PATH` (`None`: those).
    pub fn with_tor_path(mut self, path: Option<PathBuf>) -> Self {
        self.tor_path = path;
        self
    }

    /// The startup timeout of both tor processes instead of 60 s.
    pub fn with_startup_timeout(mut self, timeout: Duration) -> Self {
        self.startup_timeout = timeout;
        self
    }
}

impl TorFactory for TorNodeFactory {
    fn start(&self, onion_seed: &Key32) -> Result<Box<dyn TorHandle>, TorStartError> {
        let mut node = TorNode::with_options(
            NodeSeed::Onion(onion_seed.expose_secret()),
            true,
            self.startup_timeout,
        )
        .map_err(|_| TorStartError)?;
        node.set_tor_path(self.tor_path.clone());
        let rng = SharedRandom::clone(&self.rng);
        let mut fill = |n: &mut [u8; NONCE_LEN]| fill_random(&rng, n);
        match node.start(None, &mut fill) {
            Ok(()) => Ok(Box::new(TorNodeHandle(node))),
            Err(_) => {
                node.stop();
                Err(TorStartError)
            }
        }
    }

    fn start_socks(&self) -> Option<Result<Box<dyn SocksHandle>, TorStartError>> {
        let mut socks = SocksTor::new(true, self.startup_timeout, false);
        socks.set_tor_path(self.tor_path.clone());
        let rng = SharedRandom::clone(&self.rng);
        let mut fill = |n: &mut [u8; NONCE_LEN]| fill_random(&rng, n);
        Some(match socks.start(&mut fill) {
            Ok(_) => Ok(Box::new(SocksTorHandle(socks))),
            Err(_) => {
                socks.stop();
                Err(TorStartError)
            }
        })
    }
}

/// The started tor of the node (`state.tor`).
struct TorNodeHandle(TorNode);

impl TorHandle for TorNodeHandle {
    fn stop(&mut self) {
        self.0.stop();
    }

    /// `listener.publish(tor)`: ADD_ONION, the virtual port 80 -> `127.0.0.1:<target_port>`.
    /// The address is not returned.
    fn publish(&mut self, target_port: u16) -> Result<(), TorStartError> {
        let target = format!("127.0.0.1:{target_port}");
        self.0
            .publish(Some(&[(i64::from(VIRTUAL_PORT), target.as_str())]))
            .map(|_| ())
            .map_err(|_| TorStartError)
    }

    /// Task 240: the tor process has not exited (`TorNode::is_alive`).
    fn is_alive(&mut self) -> bool {
        self.0.is_alive()
    }
}

/// The started second tor (`state.socks`).
struct SocksTorHandle(SocksTor);

impl SocksHandle for SocksTorHandle {
    fn port(&self) -> Option<u16> {
        self.0.socks_port()
    }

    /// Task 240: the port is known and the process has not exited (`SocksTor::is_alive`).
    fn is_alive(&mut self) -> bool {
        self.0.is_alive()
    }

    fn stop(&mut self) {
        self.0.stop();
    }
}
