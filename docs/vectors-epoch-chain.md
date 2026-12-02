# Epoch chain vectors (myrtana-v2-*), recomputed with standard Python

Status: computed with the Python standard library (`hmac`, `hashlib`) by the formulas of section 17.3 of `docs\protocol-v2.md` (hash `96f397be…`). HKDF is checked against RFC 5869, case 1 (PRK and OKM matched). Vectors supplied by hand by the reviewer are NOT used: they diverge from the first step (`CK_0`).

Inputs: `epoch_id` = `000102030405060708090a0b0c0d0e0f`; `epoch_root` = `101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f`.

Values:
- `CK_0` = `11fe70633f8426d879bbec75bcefae01d7360763e87350a205b9044a4157bf9d`
- `MK_1` = `0335c43efa07e2876ee0329a9c66290e37f412f701001b2526c429821c64216a`; `nonce_1` = `7deff683b8a40ea8933fdcad`; `CK_1` = `86159823be561d709f87bea69de875071a7491fb983c0027bcacd16b2c350af2`
- `MK_2` = `e6e3d0d9477860d0c0b64af324ea80431fb174af29026d29923a54add254fcd4`; `nonce_2` = `d8419028c7576bc404b43e88`; `CK_2` = `b70a120cf2fe09aa972ebe15738bd8e129f6116b3d19e38dda0ccb8e444b8dfa`
- `MK_3` = `4f197581043da4221e81363124cabcbfef9ab33b5fda07578f0f7b4962afc6d4`; `nonce_3` = `409ef6fe2c0d76bba9d8a152`; `CK_3` = `5778174fa01197136e3680aaf53bb9375ebdfa2e3a3c1a524a26ea2dd1f8b629`

Script (reproducible, standard library only): `extract(salt, ikm) = HMAC-SHA256(salt, ikm)`; `expand(prk, info, L) = HMAC-SHA256(prk, T(i-1) || info || i)`, blocks of 32 bytes, truncated to L. Steps: `MK_i = expand(CK_{i-1}, "myrtana-v2-msg-key" || BE16(i), 32)`; `nonce_i = expand(MK_i, "myrtana-v2-msg-nonce", 12)`; `CK_i = expand(CK_{i-1}, "myrtana-v2-msg-chain-next" || BE16(i), 32)`.

Condition: the epoch code accepts these values only after they have been reproduced by an independent implementation and confirmed by a second reviewer.
