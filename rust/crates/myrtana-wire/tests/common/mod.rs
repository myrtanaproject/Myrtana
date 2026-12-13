//! Shared helpers of the integration tests: hex, SHA-256, the recorded Ed25519 oracle and the
//! Python-compatible `describe` of the parsed structures.
#![allow(dead_code)] // each test binary uses a subset

use myrtana_wire::{
    AckBundle, CheckError, Ed25519Verifier, Envelope, ErrorRef, Ik, ReqBundle, ReqContact,
    ResBundle, ResContact, Sig, SignatureReason, SignedError,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

pub fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

pub fn data_file(name: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("data")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The Ed25519 verdicts recorded from the Python `ed25519_lib.check_signature` (cryptography
/// 51.0.0 behind the strict pre-checks) by `tests\data\gen_wire_corpus.py`.
///
/// Key: (public key, SHA-256 of the signed message, signature). A call that is not in the table
/// panics: the Rust code asked to verify bytes that Python never signed or checked, i.e. the
/// signed data differ from Python's. This is NOT an Ed25519 implementation (stage 3.6).
pub struct RecordedOracle {
    table: HashMap<(Ik, [u8; 32], Sig), Result<(), SignatureReason>>,
}

impl RecordedOracle {
    pub fn load() -> Self {
        let mut table = HashMap::new();
        for (n, line) in data_file("oracle.txt").lines().enumerate() {
            let f: Vec<&str> = line.split('\t').collect();
            assert_eq!(f.len(), 4, "oracle.txt line {}", n + 1);
            let pk: Ik = unhex(f[0]).try_into().expect("pk 32");
            let h: [u8; 32] = unhex(f[1]).try_into().expect("digest 32");
            let sig: Sig = unhex(f[2]).try_into().expect("sig 64");
            let v = if f[3] == "ok" {
                Ok(())
            } else {
                Err(SignatureReason::from_code(f[3]).expect("known reason code"))
            };
            assert!(
                table.insert((pk, h, sig), v).is_none(),
                "duplicate oracle row"
            );
        }
        RecordedOracle { table }
    }

    pub fn len(&self) -> usize {
        self.table.len()
    }
}

impl Ed25519Verifier for RecordedOracle {
    fn check_signature(
        &self,
        public_key: &Ik,
        message: &[u8],
        signature: &Sig,
    ) -> Result<(), CheckError> {
        let key = (*public_key, sha256(message), *signature);
        match self.table.get(&key) {
            Some(v) => v.map_err(CheckError::Rejected),
            None => panic!(
                "oracle miss: signed message of {} bytes (sha256 {}) was never checked by Python",
                message.len(),
                hex(&key.1)
            ),
        }
    }
}

/// Python `describe()` of `gen_wire_corpus.py`: `field=value;...` in dataclass order; bytes as hex,
/// or `sha256:<hex>` when longer than 64; ints in decimal; `None`; the error `ref` dict with sorted
/// keys and unhashed bytes.
fn b(v: &[u8]) -> String {
    if v.len() <= 64 {
        hex(v)
    } else {
        format!("sha256:{}", hex(&sha256(v)))
    }
}

pub trait Describe {
    fn describe(&self) -> String;
}

impl Describe for ReqBundle {
    fn describe(&self) -> String {
        format!(
            "ik_a={};ik_b={};created_at={};nonce_a={};flags={};sig={}",
            b(&self.ik_a),
            b(&self.ik_b),
            self.created_at,
            b(&self.nonce_a),
            self.flags,
            b(&self.sig)
        )
    }
}

impl Describe for ResBundle {
    fn describe(&self) -> String {
        format!(
            "ik_b={};nonce_a={};flags={};keys={};sig={}",
            b(&self.ik_b),
            b(&self.nonce_a),
            self.flags,
            b(&self.keys[..]),
            b(&self.sig)
        )
    }
}

impl Describe for AckBundle {
    fn describe(&self) -> String {
        format!(
            "ik_b={};msg_id={};ack_kind={};flags={};block={};sig={}",
            b(&self.ik_b),
            b(&self.msg_id),
            self.ack_kind,
            self.flags,
            b(&self.block),
            b(&self.sig)
        )
    }
}

impl Describe for ReqContact {
    fn describe(&self) -> String {
        format!(
            "ik_a={};created_at={};nonce_a={};sig={}",
            b(&self.ik_a),
            self.created_at,
            b(&self.nonce_a),
            b(&self.sig)
        )
    }
}

impl Describe for ResContact {
    fn describe(&self) -> String {
        format!(
            "ik_b={};nonce_a={};keys={};sig={}",
            b(&self.ik_b),
            b(&self.nonce_a),
            b(&self.keys[..]),
            b(&self.sig)
        )
    }
}

impl Describe for SignedError {
    fn describe(&self) -> String {
        let r = match &self.ref_ {
            ErrorRef::RateLimited {
                nonce_a,
                retry_after_s,
            } => format!("nonce_a:{},retry_after_s:{retry_after_s}", hex(nonce_a)),
            ErrorRef::StaleRequest { nonce_a } => format!("nonce_a:{}", hex(nonce_a)),
            ErrorRef::EpochExceeded {
                msg_id,
                epoch_id,
                msg_index,
            } => format!(
                "epoch_id:{},msg_id:{},msg_index:{msg_index}",
                hex(epoch_id),
                hex(msg_id)
            ),
            ErrorRef::KeyLost {
                msg_id,
                epoch_id,
                key_id,
            } => format!(
                "epoch_id:{},key_id:{key_id},msg_id:{}",
                hex(epoch_id),
                hex(msg_id)
            ),
            ErrorRef::Expired { msg_id } => format!("msg_id:{}", hex(msg_id)),
        };
        format!(
            "ptype={};signer={};ref={{{r}}};sig={}",
            self.ptype,
            b(&self.signer),
            b(&self.sig)
        )
    }
}

impl Describe for Envelope {
    fn describe(&self) -> String {
        format!(
            "ik_s={};epoch_id={};msg_index={};msg_id={};created_at={};flags={};header={};\
             payload={};sig={};key_id={};hpke_encap={};body={}",
            b(&self.ik_s),
            b(&self.epoch_id),
            self.msg_index,
            b(&self.msg_id),
            self.created_at,
            self.flags,
            b(&self.header),
            b(&self.payload),
            b(&self.sig),
            self.key_id.map_or("None".to_string(), |k| k.to_string()),
            self.hpke_encap.map_or("None".to_string(), |e| b(&e)),
            b(&self.body)
        )
    }
}
