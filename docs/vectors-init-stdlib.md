# End-to-end init vector (standard library), subpackage 35g

Date: 2026-11-18. Source of the values: `crypto\v2\test_b2_35g.py`, an implementation on the standard library (hashlib, hmac): X25519 per RFC 7748, HPKE base mode per RFC 9180 (DHKEM X25519, HKDF-SHA256, ChaCha20Poly1305; only the KEM and export are used). The implementation is checked against RFC 9180 A.2.1 (`docs\vectors-rfc.md`) and matches the protocol implementation in `crypto\v2` (test `InitVectorStdlib.test_init_chain_matches_protocol`).

Inputs (deterministic, hex):
- skB (Bob's private pre-key) = SHA-256(`myrtana-35g-bob-prekey`) = `0cf993bc70459038a92cb11be6078f4f4b889d396dcaf96532eb725ad0e1b599`
- pkB = X25519(skB, 9) = `8e7b74cadcd4d2702704beff13c0bc86d27baa175fb626ab0f30786487cf6842`
- skE (the sender's ephemeral key) = SHA-256(`myrtana-35g-sender-eph`) = `9b056e8098836b8bdec832d7d0db1cad100492770f0e3fb60ec91aee7eb237cc`
- IK_A (sender) = `ec411f286cc11b57adb7a73875edafef230418c4928b6421ce3698001d4b2c4e`
- IK_B (recipient, Bob) = `6d7e5c8f219323ce90df6d70eff5da9c7b69cf599cc8634600158c88582e6680`
- epoch_id = `000102030405060708090a0b0c0d0e0f`
- KEY_ID = `01020304`

Intermediate and output values:
- info = `"myrtana-v2-epoch-init" || IK_A || IK_B || epoch_id || KEY_ID` = `6d797274616e612d76322d65706f63682d696e6974ec411f286cc11b57adb7a73875edafef230418c4928b6421ce3698001d4b2c4e6d7e5c8f219323ce90df6d70eff5da9c7b69cf599cc8634600158c88582e6680000102030405060708090a0b0c0d0e0f01020304`
- enc = `255456811ee3f9a7b9ad6554a540d7ec528a8fb8ef3e51851850690f9f769937`
- shared_secret = `74c0f52af352ffc3cdb2ee6cdea5aa82f94a43f1a3a016a068be70c37d56782c`
- epoch_root = export(`myrtana-v2-epoch-root`, 32) = `f4a6d366b61ded5d706eaeb13b3ed66596dc136c0d772728096329b515e47b0a`
- CK_0 = HKDF-Extract(salt = epoch_id, IKM = epoch_root) = `3e07c57be172d487f350881bc13934dfad64fe237ce7c22cc0bf9ba65053076a`

Check: `python -m unittest test_b2_35g` in crypto\v2 (venv). The values are not entered from memory: the test recomputes them.
