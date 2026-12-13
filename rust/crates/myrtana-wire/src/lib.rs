//! Myrtana v2 wire format (stage 3.1 and 3.2 of the port).
//!
//! * [`wire`] — parsing and assembly of the service packets, the signed data (`wire.py`);
//! * [`verify`] — parse-then-verify of signed packets (`wire_verify.py`); Ed25519 itself is behind
//!   the [`verify::Ed25519Verifier`] trait (stage 3.6).
//!
//! Standard library only.

// Task 285 (SEC-13): `unsafe` only in `myrtana-memlock`.
#![forbid(unsafe_code)]

pub mod verify;
pub mod wire;

pub use verify::{
    CheckError, Ed25519Verifier, SignatureReason, UnavailableVerifier, VerifyError,
    verify_ack_bundle, verify_envelope, verify_error, verify_req_bundle, verify_req_contact,
    verify_res_bundle, verify_res_contact,
};
pub use wire::*;

#[cfg(test)]
mod tests {
    //! Port of the builder / layout parts of `test_wire.py` (the parser cases of `test_wire.py`
    //! and `test_wire_boundaries_pytest.py` are replayed from the recorded corpus in
    //! `tests\parity.rs`).
    use super::*;

    const IK_A: Ik = {
        let mut a = [0u8; 32];
        let mut i = 0;
        while i < 32 {
            a[i] = i as u8;
            i += 1;
        }
        a
    };
    const IK_B: Ik = {
        let mut a = [0u8; 32];
        let mut i = 0;
        while i < 32 {
            a[i] = 32 + i as u8;
            i += 1;
        }
        a
    };
    const NONCE: Nonce = [0x11; 32];
    const MSG_ID: MsgId = [0x22; 16];
    const EPOCH: EpochId = [0x33; 16];
    const SIG: Sig = [0x44; 64];

    fn keys() -> Box<Keys> {
        let mut k = Box::new([0u8; KEYS_LEN]);
        for (i, b) in k.iter_mut().enumerate() {
            *b = ((i * 7) & 0xFF) as u8;
        }
        k
    }

    #[test]
    fn constants_match_spec() {
        assert_eq!(DOMAIN, b"MYRTANA-v2");
        assert_eq!(REQ_BUNDLE_LEN, 171);
        assert_eq!(REQ_CONTACT_LEN, 138);
        assert_eq!(RES_CONTACT_LEN, 3731);
        assert_eq!(RES_BUNDLE_LEN, 3732);
        assert_eq!(ACK_LEN_NO_BLOCK, 116);
        assert_eq!(ACK_LEN_WITH_BLOCK, 3749);
        assert_eq!(MAX_PACKET, 3749);
        assert_eq!(KEYS_LEN, 3600);
        assert_eq!(ENVELOPE_MIN_LEN, 157);
        assert_eq!(EPOCH_INIT_MIN_PAYLOAD, 52);
        let lens: Vec<_> = (0x10..=0x14).map(err_len).collect();
        assert_eq!(
            lens,
            [Some(134), Some(130), Some(132), Some(134), Some(114)]
        );
        for t in (0u8..=0xFF).filter(|t| !(0x10..=0x14).contains(t)) {
            assert_eq!(err_len(t), None);
        }
    }

    #[test]
    fn req_bundle_roundtrip_and_offsets() {
        let pkt = build_req_bundle(&IK_A, &IK_B, 0x0102030405060708, &NONCE, 0x01, &SIG).unwrap();
        assert_eq!(pkt.len(), 171);
        assert_eq!(&pkt[0..2], &[VER, T_REQ_BUNDLE]);
        assert_eq!(&pkt[2..34], &IK_A);
        assert_eq!(&pkt[34..66], &IK_B);
        assert_eq!(&pkt[66..74], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(&pkt[74..106], &NONCE);
        assert_eq!(pkt[106], 0x01);
        assert_eq!(&pkt[107..171], &SIG);
        let r = parse_req_bundle(&pkt).unwrap();
        assert_eq!(
            r,
            ReqBundle {
                ik_a: IK_A,
                ik_b: IK_B,
                created_at: 0x0102030405060708,
                nonce_a: NONCE,
                flags: 1,
                sig: SIG
            }
        );
    }

    #[test]
    fn req_bundle_signed_layout_and_recipient_binding() {
        let s = signed_req_bundle(&IK_A, &IK_B, 5, &NONCE, 0x01);
        assert_eq!(s.len(), 116);
        assert_eq!(&s[..10], DOMAIN);
        assert_eq!(s[10], T_REQ_BUNDLE);
        assert_eq!(&s[11..43], &IK_A);
        assert_eq!(&s[43..75], &IK_B);
        assert_eq!(&s[75..83], &5u64.to_be_bytes());
        assert_eq!(&s[83..115], &NONCE);
        assert_eq!(s[115], 0x01);
        assert_ne!(
            signed_req_bundle(&IK_A, &IK_B, 5, &NONCE, 0),
            signed_req_bundle(&IK_A, &[0x33; 32], 5, &NONCE, 0)
        );
    }

    #[test]
    fn req_bundle_builder_and_parser_check_flags() {
        for bad in [0x02u8, 0x04, 0x80, 0xFE] {
            let err = ParseError::ReservedFlags {
                packet: Packet::ReqBundle,
                flags: bad,
            };
            assert_eq!(
                build_req_bundle(&IK_A, &IK_B, 0, &NONCE, bad, &SIG),
                Err(err.clone())
            );
            let mut pkt = build_req_bundle(&IK_A, &IK_B, 0, &NONCE, 0, &SIG).unwrap();
            pkt[106] = bad;
            assert_eq!(parse_req_bundle(&pkt), Err(err));
        }
    }

    #[test]
    fn res_bundle_builder() {
        let k = keys();
        let pkt = build_res_bundle(&IK_B, &NONCE, 0x01, &k, &SIG).unwrap();
        assert_eq!(pkt.len(), RES_BUNDLE_LEN);
        let r = parse_res_bundle(&pkt).unwrap();
        assert_eq!(
            (r.ik_b, r.nonce_a, r.flags, &r.keys, r.sig),
            (IK_B, NONCE, 1, &k, SIG)
        );
        let e = build_res_bundle(&IK_B, &NONCE, 0x02, &k, &SIG).unwrap_err();
        assert_eq!(
            e.to_string(),
            "RES_BUNDLE: non-zero reserved bits of flags 0x02"
        );
        assert_eq!(signed_res_bundle(&IK_A, &IK_B, &NONCE, 0, &k).len(), 3709);
    }

    #[test]
    fn res_and_req_contact_builders() {
        let k = keys();
        let pkt = build_res_contact(&IK_B, &NONCE, &k, &SIG);
        assert_eq!(pkt.len(), RES_CONTACT_LEN);
        let r = parse_res_contact(&pkt).unwrap();
        assert_eq!((r.ik_b, r.nonce_a, &r.keys, r.sig), (IK_B, NONCE, &k, SIG));
        assert_eq!(signed_res_contact(&IK_A, &IK_B, &NONCE, &k).len(), 3708);
        let pkt = build_req_contact(&IK_A, 7, &NONCE, &SIG);
        assert_eq!(pkt.len(), 138);
        let r = parse_req_contact(&pkt).unwrap();
        assert_eq!(
            (r.ik_a, r.created_at, r.nonce_a, r.sig),
            (IK_A, 7, NONCE, SIG)
        );
        assert_eq!(signed_req_contact(&IK_A, 7, &NONCE).len(), 83);
    }

    #[test]
    fn ack_builder_checks_in_python_order() {
        let mut block = NONCE.to_vec();
        block.push(KEY_COUNT);
        block.extend_from_slice(&*keys());
        let pkt = build_ack_bundle(&IK_B, &MSG_ID, 1, 0x00, &[], &SIG).unwrap();
        assert_eq!(pkt.len(), 116);
        let pkt = build_ack_bundle(&IK_B, &MSG_ID, 0, 0x03, &block, &SIG).unwrap();
        assert_eq!(pkt.len(), 3749);
        assert_eq!(parse_ack_bundle(&pkt).unwrap().block, block);
        // ack_kind first, then flags, then the block
        let e = build_ack_bundle(&IK_B, &MSG_ID, 2, 0x80, &block, &SIG).unwrap_err();
        assert_eq!(e.to_string(), "ACK_BUNDLE: ack_kind 0x02");
        let e = build_ack_bundle(&IK_B, &MSG_ID, 0, 0x80, &block, &SIG).unwrap_err();
        assert_eq!(e.to_string(), "ACK_BUNDLE: flags 0x80");
        for (flags, blk) in [(0x01u8, &[][..]), (0x00, &block[..]), (0x02, &block[..])] {
            let e = build_ack_bundle(&IK_B, &MSG_ID, 0, flags, blk, &SIG).unwrap_err();
            assert_eq!(
                e.to_string(),
                "ACK_BUNDLE: the bundle block does not match flags"
            );
        }
        assert_eq!(
            signed_ack_bundle(&IK_A, &IK_B, &MSG_ID, 0, 0, &[]).len(),
            93
        );
        assert_eq!(
            signed_ack_bundle(&IK_A, &IK_B, &MSG_ID, 0, 1, &block).len(),
            93 + 3633
        );
    }

    fn all_refs() -> Vec<(ErrorRef, Vec<u8>)> {
        vec![
            (
                ErrorRef::RateLimited {
                    nonce_a: NONCE,
                    retry_after_s: 60,
                },
                [&NONCE[..], &60u32.to_be_bytes()].concat(),
            ),
            (ErrorRef::StaleRequest { nonce_a: NONCE }, NONCE.to_vec()),
            (
                ErrorRef::EpochExceeded {
                    msg_id: MSG_ID,
                    epoch_id: EPOCH,
                    msg_index: 3,
                },
                [&MSG_ID[..], &EPOCH, &3u16.to_be_bytes()].concat(),
            ),
            (
                ErrorRef::KeyLost {
                    msg_id: MSG_ID,
                    epoch_id: EPOCH,
                    key_id: 0xDEADBEEF,
                },
                [&MSG_ID[..], &EPOCH, &0xDEADBEEFu32.to_be_bytes()].concat(),
            ),
            (ErrorRef::Expired { msg_id: MSG_ID }, MSG_ID.to_vec()),
        ]
    }

    #[test]
    fn errors_build_parse_roundtrip() {
        for (r, body) in all_refs() {
            let t = r.ptype();
            let pkt = build_error(&IK_B, &r, &SIG);
            assert_eq!(Some(pkt.len()), err_len(t));
            assert_eq!(pkt, [&[VER, t][..], &IK_B, &body, &SIG].concat());
            let e = parse_error(&pkt).unwrap();
            assert_eq!(
                e,
                SignedError {
                    ptype: t,
                    signer: IK_B,
                    ref_: r,
                    sig: SIG
                }
            );
        }
    }

    #[test]
    fn errors_signed_key_order() {
        // 0x10–0x11: addressee first, then signer; 0x12–0x14: signer first, then addressee.
        // Here signer = IK_B, addressee = IK_A.
        for (r, body) in all_refs() {
            let s = signed_error(&r, &IK_B, &IK_A);
            assert_eq!(&s[..10], DOMAIN);
            assert_eq!(s[10], r.ptype());
            let (first, second) = if r.ptype() <= T_ERR_STALE_REQUEST {
                (IK_A, IK_B)
            } else {
                (IK_B, IK_A)
            };
            assert_eq!(&s[11..43], &first);
            assert_eq!(&s[43..75], &second);
            assert_eq!(&s[75..], &body[..]);
        }
    }

    #[test]
    fn envelope_header_builder() {
        let h = build_envelope_header(&IK_B, &EPOCH, 5, &MSG_ID, 1000, 0).unwrap();
        let mut expect = vec![VER, T_DATA_ENVELOPE];
        expect.extend_from_slice(&IK_B);
        expect.extend_from_slice(&EPOCH);
        expect.extend_from_slice(&5u16.to_be_bytes());
        expect.extend_from_slice(&MSG_ID);
        expect.extend_from_slice(&1000u64.to_be_bytes());
        expect.push(0);
        assert_eq!(&h[..], &expect[..]);
        for bad in [0x02u8, 0x80, 0xFF] {
            let e = build_envelope_header(&IK_B, &EPOCH, 5, &MSG_ID, 1000, bad).unwrap_err();
            assert_eq!(e.to_string(), "build_envelope_header: flags");
        }
        let s = signed_envelope(&h, &[0x55; 16]);
        assert_eq!(&s[..10], DOMAIN);
        assert_eq!(s[10], T_DATA_ENVELOPE);
        assert_eq!(s.len(), 10 + 1 + 77 + 16);
        let pkt = build_envelope(&h, &[0x55; 16], &SIG);
        assert_eq!(pkt.len(), ENVELOPE_MIN_LEN);
        let e = parse_envelope(&pkt).unwrap();
        assert_eq!(e.header, h);
        assert_eq!(e.key_id, None);
        assert_eq!(e.body, vec![0x55; 16]);
    }

    #[test]
    fn envelope_epoch_init_fields() {
        let h = build_envelope_header(&IK_B, &EPOCH, 5, &MSG_ID, 1000, FLAG_EPOCH_INIT).unwrap();
        let payload = [&0xCAFEBABEu32.to_be_bytes()[..], &[0x66; 32], &[0x77; 16]].concat();
        let e = parse_envelope(&build_envelope(&h, &payload, &SIG)).unwrap();
        assert_eq!(e.key_id, Some(0xCAFEBABE));
        assert_eq!(e.hpke_encap, Some([0x66; 32]));
        assert_eq!(e.body, vec![0x77; 16]);
        let e = parse_envelope(&build_envelope(&h, &[0; 51], &SIG)).unwrap_err();
        assert_eq!(
            e.to_string(),
            "DATA_ENVELOPE: payload 51 < 52 with IS_EPOCH_INIT"
        );
    }

    #[test]
    fn every_truncation_is_rejected_with_the_python_reason() {
        let ack = build_ack_bundle(&IK_B, &MSG_ID, 0, 0, &[], &SIG).unwrap();
        for n in 0..ack.len() {
            let e = parse_ack_bundle(&ack[..n]).unwrap_err();
            let want = match n {
                0..2 => ParseError::AckVersionOrType,
                2..52 => ParseError::AckShort,
                _ => ParseError::AckLength {
                    got: n,
                    expected: ACK_LEN_NO_BLOCK,
                },
            };
            assert_eq!(e, want, "ACK_BUNDLE truncated to {n}");
        }
        let err = build_error(&IK_B, &ErrorRef::Expired { msg_id: MSG_ID }, &SIG);
        for n in 0..err.len() {
            let e = parse_error(&err[..n]).unwrap_err();
            let want = match n {
                0..2 => ParseError::ErrorShort,
                _ => ParseError::Length {
                    ptype: T_ERR_EXPIRED,
                    got: n,
                    expected: 114,
                },
            };
            assert_eq!(e, want, "error truncated to {n}");
        }
        let h = build_envelope_header(&IK_B, &EPOCH, 1, &MSG_ID, 0, 0).unwrap();
        let env = build_envelope(&h, &[0; 16], &SIG);
        for n in 0..env.len() {
            assert_eq!(
                parse_envelope(&env[..n]),
                Err(ParseError::EnvelopeLength { got: n }),
                "envelope truncated to {n}"
            );
        }
        let req = build_req_bundle(&IK_A, &IK_B, 0, &NONCE, 0, &SIG).unwrap();
        for n in 0..req.len() {
            assert_eq!(
                parse_req_bundle(&req[..n]),
                Err(ParseError::Length {
                    ptype: T_REQ_BUNDLE,
                    got: n,
                    expected: REQ_BUNDLE_LEN
                })
            );
        }
    }

    #[test]
    fn oversize_envelope_is_not_limited_by_the_parser() {
        // Python parity: MAX_PACKET is the transport's limit, parse_envelope has no upper bound.
        let h = build_envelope_header(&IK_B, &EPOCH, 1, &MSG_ID, 0, 0).unwrap();
        let pkt = build_envelope(&h, &vec![0; MAX_PACKET], &SIG);
        assert!(pkt.len() > MAX_PACKET);
        assert_eq!(parse_envelope(&pkt).unwrap().payload.len(), MAX_PACKET);
    }
}
