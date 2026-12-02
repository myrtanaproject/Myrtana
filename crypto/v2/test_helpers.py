"""Shared builders of ACK_BUNDLE packets for the tests (moved out of test_b2 during a pause).

Only the packet builders and the MSG_ID constant. The B2 check logic does not belong here: it stays
in the draft drafts\\b2_draft_test.py.txt, which is not run.
"""

import hashlib

import ed25519_strict as ed
import wire
from test_protocol_a import IK_A, IK_B, KEYS, SEED_B

MSG_ID = hashlib.sha256(b"b2-msg").digest()[:16]


def ack_packet(msg_id=MSG_ID, kind=0x00, flags=0x00, block=b"", seed=SEED_B, ik_b=IK_B):
    sig = ed.sign(seed, wire.signed_ack_bundle(IK_A, ik_b, msg_id, kind, flags, block))
    return bytes([wire.VER, wire.T_ACK_BUNDLE]) + ik_b + msg_id + bytes([kind, flags]) + block + sig


def ack_block(nonce, keys=KEYS):
    return nonce + bytes([wire.KEY_COUNT]) + keys
