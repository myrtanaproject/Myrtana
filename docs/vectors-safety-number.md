# Safety Number vectors (protocol v2, section 10)

Step C of package D, 2026-11-23. The reference strings were computed in advance, not taken from the implementation of `myrtana-core`.

## How they were obtained

1. Input IKs: `SHA-256(label)` for string labels, plus two variants of one key (differing in one byte). Each key is 32 bytes; the labels are listed in `vectors-safety-number-gen.py`.
2. For each pair: sorting `IK_1 = min`, `IK_2 = max` (byte by byte), password `IK_1 || IK_2` (64 bytes).
3. `DK` = PBKDF2-HMAC-SHA512, salt `MyrtanaFingerprint` (18 bytes ASCII), 5200 iterations, 60 bytes. Computed **in two independent ways**: `openssl kdf -keylen 60 -kdfopt digest:SHA512 -kdfopt hexpass:… -kdfopt hexsalt:… -kdfopt iter:5200 PBKDF2` (OpenSSL 3.5.x) and `hashlib.pbkdf2_hmac`. A mismatch would stop the generator; there were no mismatches.
4. Blocks of 5 bytes, `uint40` big-endian, `mod 100000`, five digits with leading zeros (steps 4–7 of section 10). The mapping is written again in the generator, not taken from `safety_number.py`.
5. The module `safety_number.py` is checked against these strings: all vectors match.

Reproduction: `python -I docs\vectors-safety-number-gen.py <file.json>` (requires `openssl` in PATH).

## Mandatory cases

- `only-byte0` and `only-byte31` — keys differ only in the first and in the last byte;
- `equal-keys` — `IK_A == IK_B`;
- `pair-1-reversed` — the same pair in reverse order: the string must match `pair-1`;
- pairs with `IK_A > IK_B` and `IK_A < IK_B` are present (field `a_gt_b`).

## Vectors

| name | IK_A (hex) | IK_B (hex) | a_gt_b | 60 digits (openssl = hashlib) |
|---|---|---|---|---|
| pair-1 | `627e5c8a08e49f3bddd86ad0f34944dbf5cc7b812d6ccb79e0d4a04ac50f0083` | `2a2632c76c824762a511a51d09a97aa7d2a614ff6ca79f3792cd4cd2914ff9e1` | yes | `493365529703247606146653638644002006171909839910533988462397` |
| pair-2 | `983b57429a42b7436036e72e1f79235f4b7d5b414212c5565eece27e3270d39f` | `a57e9300913ac2462dd1f7f9303deb42f6eee11ebfc463b31cea3fd5f14c55f8` | no | `819559318044641697503157294440008374256693652264820760774594` |
| pair-3 | `dc7f9a48cd337bb57029dd41a038382127b12593d8fee2d45d1d7644bab4c209` | `b8970c070c553d7434aa008222c05ecdfd464c6430fd7f02269809a26f70962b` | yes | `635364906569072588564292878291060076573181561514124769589362` |
| pair-4 | `76837a26e687a7beb5befeac601da7a6bbb9d83760758d6753930af1de138119` | `eb3a6bbe3585f3780d64f89a9f2a42f2dca62a66bf158e16e2d6986771510b23` | no | `433493239450872369433398890650971673962293141097175658507476` |
| pair-5 | `9900d050748a8cf53bb9df18c4122488613e779e9e10bdca1179f4567394ec7f` | `907400eff6321198168a6347bb00e44677622a7cb81939baa9dbddcbc5fea448` | yes | `775425040812553546174516909462749392013022464704277947571200` |
| only-byte0 | `01e528b47ee91f520af321fdc389c4895455876b1583920d499a4efbe3912ae2` | `00e528b47ee91f520af321fdc389c4895455876b1583920d499a4efbe3912ae2` | yes | `894709806729133649234361121587598148365726545094725209454800` |
| only-byte31 | `01e528b47ee91f520af321fdc389c4895455876b1583920d499a4efbe3912ae2` | `01e528b47ee91f520af321fdc389c4895455876b1583920d499a4efbe3912a62` | yes | `667109502724426559063962076783931196320618421054865003360450` |
| equal-keys | `01e528b47ee91f520af321fdc389c4895455876b1583920d499a4efbe3912ae2` | `01e528b47ee91f520af321fdc389c4895455876b1583920d499a4efbe3912ae2` | no | `460927751396399704671229383930548085287138167455157742478141` |
| pair-1-reversed | `2a2632c76c824762a511a51d09a97aa7d2a614ff6ca79f3792cd4cd2914ff9e1` | `627e5c8a08e49f3bddd86ad0f34944dbf5cc7b812d6ccb79e0d4a04ac50f0083` | no | `493365529703247606146653638644002006171909839910533988462397` |

These IKs are test values, not user keys. Display example (`format_for_display`): groups of five digits separated by spaces.
