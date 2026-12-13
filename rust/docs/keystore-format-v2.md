# Формат `keys.sqlite` версии 2: инвентаризация и план этапа 4

**Внутренний документ, инвентаризация формата; не часть публичной спецификации.**

Задача 203 (этап 4 порта), 2026-12-03. Источник истины — Python-код `C:\Share\claude\myrtana_pub\crypto\v2\`,
ревизия совпадает с `docs\baseline\revision.md` (хеш `storage.py` = `b5dd3b9865a96a2a`). Код Python и Rust не
менялся. Ссылки вида `storage.py:NNN` — номера строк в этой ревизии. Поведение в разделе 3 проверено запуском
`storage.py` (Python 3.14.7, SQLite 3.50.4, argon2-cffi 25.1.0, cryptography 51.0.0) на временных файлах во
временной папке; файлы проекта не трогались.

**Эталон совместимости — `C:\Share\claude\myrtana_pub\crypto\v2\storage.py` (формат 2, ревизия b5dd3b98). Копия `C:\Share\claude\Myrtana\crypto\v2\storage.py` — формат 1, не эталон; её тексты и строки в этом документе не использовать.**

Фактические пути:

- `storage.py` — `C:\Share\claude\myrtana_pub\crypto\v2\storage.py` (4252 строки).
- `key-domains.md` — `C:\Share\claude\myrtana_pub\docs\key-domains.md`; копия `C:\Share\claude\myrtana-rs\vectors\key-domains.md` (хеши совпадают).
- `test_storage_kat` — **не в `vectors\`**, а тестом `C:\Share\claude\myrtana_pub\crypto\v2\test_storage_kat.py`. В `crypto\v2\vectors\` и `myrtana-rs\vectors\` файлов с KAT хранилища нет.
- `PORT-STEPS.md`, `PORT-PLAN.md` — в `C:\Share\claude\Myrtana\` (не в `myrtana-rs`).
- Крейты `myrtana-store` и `myrtana-lock` — заглушки этапа 2 (по 174 байта, только `skeleton_builds`).

---

## 1. Схема

### 1.1 Общие свойства файла

| Свойство | Значение | Где |
|---|---|---|
| Соединение | `sqlite3.connect(path, isolation_level=None)` — автокоммит, транзакции явные (`BEGIN IMMEDIATE`) | `storage.py:1503-1507` |
| `PRAGMA secure_delete = ON` | на каждом соединении `KeyStore` (не сохраняется в файле) | `storage.py:1506` |
| `journal_mode` | `delete` (по умолчанию, не меняется); WAL не используется | проверено |
| `page_size` / `encoding` / `auto_vacuum` | 4096 / UTF-8 / 0 (по умолчанию) | проверено |
| `user_version`, `application_id` | 0 и 0 — версия формата хранится не здесь, а в `meta.format_version` | проверено |
| busy timeout | 5 с (умолчание `sqlite3.connect(timeout=5.0)`; явно не задаётся) | стандартная библиотека |
| Внешние ключи, триггеры, представления | нет | `storage.py:391-559` |

Таблицы создаются двумя скриптами: `_SCHEMA` (meta, prekeys) и `PROTOCOL_A_SCHEMA` (остальные 14 таблиц и один
индекс). Оба — только в `KeyStore.create` (`storage.py:1534-1536`). `KeyStore.open` и `protocol_a_db()` таблиц не
создают (`storage.py:1072-1080`).

**Таблицы `state_mac` нет.** В постановке 203 и в `PORT-STEPS.md` 4.1 она названа таблицей; фактически MAC
состояния — это строки таблицы `meta` (раздел 1.3).

### 1.2 DDL дословно

`storage.py:391-408` (`_SCHEMA`):

```sql
CREATE TABLE meta (
    name  TEXT PRIMARY KEY,
    value BLOB NOT NULL
) WITHOUT ROWID;
CREATE TABLE prekeys (
    contact_id BLOB NOT NULL CHECK (length(contact_id) = 32),
    key_id     BLOB NOT NULL CHECK (length(key_id) = 4),
    nonce      BLOB NOT NULL CHECK (length(nonce) = 12),
    ciphertext BLOB NOT NULL CHECK (length(ciphertext) = 48),
    status     TEXT NOT NULL CHECK (status IN ('ACTIVE', 'DEPRECATED', 'USED')),
    row_mac    BLOB NOT NULL CHECK (length(row_mac) = 32),
    deprecated_at_ms INTEGER CHECK (deprecated_at_ms IS NULL OR deprecated_at_ms >= 0),
    ver        INTEGER NOT NULL CHECK (ver >= 1),
    used_at_ms INTEGER CHECK (used_at_ms IS NULL OR used_at_ms >= 0),
    PRIMARY KEY (contact_id, key_id)
) WITHOUT ROWID;
```

`storage.py:444-559` (`PROTOCOL_A_SCHEMA`):

```sql
CREATE TABLE IF NOT EXISTS alice_pool (
    contact_id  BLOB NOT NULL CHECK (length(contact_id) = 32),
    key_id      BLOB NOT NULL CHECK (length(key_id) = 4),
    nonce_a     BLOB NOT NULL CHECK (length(nonce_a) = 32),
    nonce       BLOB NOT NULL CHECK (length(nonce) = 12),
    ciphertext  BLOB NOT NULL CHECK (length(ciphertext) = 48),
    status      TEXT NOT NULL CHECK (status IN ('AVAILABLE', 'USED', 'DEPRECATED')),
    row_mac     BLOB NOT NULL CHECK (length(row_mac) = 32),
    ver         INTEGER NOT NULL CHECK (ver >= 1),
    received_at_ms INTEGER NOT NULL CHECK (received_at_ms >= 0),
    deprecated_at_ms INTEGER CHECK (deprecated_at_ms IS NULL OR deprecated_at_ms >= 0),
    PRIMARY KEY (contact_id, key_id)
);
CREATE TABLE IF NOT EXISTS epoch_keys (
    contact_id      BLOB NOT NULL CHECK (length(contact_id) = 32),
    epoch_id        BLOB NOT NULL CHECK (length(epoch_id) = 16),
    last_msg_index  INTEGER NOT NULL CHECK (last_msg_index BETWEEN 0 AND 50),
    last_active_ms  INTEGER NOT NULL CHECK (last_active_ms >= 0),
    created_at_ms   INTEGER NOT NULL CHECK (created_at_ms >= 0),
    nonce           BLOB NOT NULL CHECK (length(nonce) = 12),
    ciphertext      BLOB NOT NULL CHECK (length(ciphertext) = 48),
    row_mac         BLOB NOT NULL CHECK (length(row_mac) = 32),
    ver             INTEGER NOT NULL CHECK (ver >= 1),
    PRIMARY KEY (contact_id, epoch_id)
);
CREATE TABLE IF NOT EXISTS time_floor (
    contact_id      BLOB PRIMARY KEY CHECK (length(contact_id) = 32),
    max_observed_ms INTEGER NOT NULL CHECK (max_observed_ms >= 0)
);
CREATE TABLE IF NOT EXISTS err_throttle (
    ik            BLOB PRIMARY KEY CHECK (length(ik) = 32),
    last_sent_ms  INTEGER NOT NULL CHECK (last_sent_ms >= 0)
);
CREATE TABLE IF NOT EXISTS nonce_cache (
    ik_a          BLOB NOT NULL CHECK (length(ik_a) = 32),
    nonce_a       BLOB NOT NULL CHECK (length(nonce_a) = 32),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    expires_at_ms INTEGER NOT NULL,
    PRIMARY KEY (ik_a, nonce_a)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS rejected_contacts (
    ik_a          BLOB NOT NULL CHECK (length(ik_a) = 32),
    nonce_a       BLOB NOT NULL CHECK (length(nonce_a) = 32),
    expires_at_ms INTEGER NOT NULL,
    PRIMARY KEY (ik_a, nonce_a)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS bob_cooldown (
    ik_a          BLOB PRIMARY KEY CHECK (length(ik_a) = 32),
    started_at_ms INTEGER NOT NULL CHECK (started_at_ms >= 0)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS msg_id_cache (
    ik_s           BLOB NOT NULL CHECK (length(ik_s) = 32),
    msg_id         BLOB NOT NULL CHECK (length(msg_id) = 16),
    received_at_ms INTEGER NOT NULL CHECK (received_at_ms >= 0),
    created_at_ms  INTEGER NOT NULL CHECK (created_at_ms >= 0),
    ttl_base_ms    INTEGER NOT NULL,
    PRIMARY KEY (ik_s, msg_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS pending_requests (
    nonce_a       BLOB PRIMARY KEY CHECK (length(nonce_a) = 32),
    kind          INTEGER NOT NULL CHECK (kind IN (1, 4)),
    peer_ik       BLOB CHECK (peer_ik IS NULL OR length(peer_ik) = 32),
    opened_at_ms  INTEGER NOT NULL CHECK (opened_at_ms >= 0),
    expires_at_ms INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS outbound_pending (
    msg_id        BLOB PRIMARY KEY CHECK (length(msg_id) = 16),
    peer_ik       BLOB NOT NULL CHECK (length(peer_ik) = 32),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    status        TEXT NOT NULL
                  CHECK (status IN ('OPEN', 'CLOSED', 'EXPIRED_ON_RECIPIENT'))
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS pending_hard_reset (
    ik_a           BLOB PRIMARY KEY CHECK (length(ik_a) = 32),
    nonce_a        BLOB NOT NULL CHECK (length(nonce_a) = 32),
    created_at_ms  INTEGER NOT NULL CHECK (created_at_ms >= 0),
    received_at_ms INTEGER NOT NULL CHECK (received_at_ms >= 0),
    expires_at_ms  INTEGER NOT NULL,
    request        BLOB NOT NULL CHECK (length(request) IN (171, 3731)),
    ver            INTEGER NOT NULL CHECK (ver >= 1),
    row_mac        BLOB NOT NULL CHECK (length(row_mac) = 32)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS send_queue (
    contact_id    BLOB NOT NULL CHECK (length(contact_id) = 32),
    msg_id        BLOB NOT NULL CHECK (length(msg_id) = 16),
    status        TEXT NOT NULL CHECK (status IN ('WAITING_KEYS', 'EXPIRED')),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms >= 0),
    payload       BLOB CHECK (payload IS NULL OR length(payload) >= 28),
    ver           INTEGER NOT NULL CHECK (ver >= 1),
    row_mac       BLOB NOT NULL CHECK (length(row_mac) = 32),
    CHECK ((status = 'WAITING_KEYS') = (payload IS NOT NULL)),
    PRIMARY KEY (contact_id, msg_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS contacts (
    ik            BLOB PRIMARY KEY CHECK (length(ik) = 32),
    onion_index   BLOB NOT NULL UNIQUE CHECK (length(onion_index) = 32),
    onion_address BLOB NOT NULL CHECK (length(onion_address) = 90),
    display_name  BLOB NOT NULL CHECK (length(display_name) BETWEEN 29 AND 284),
    added_at_ms   INTEGER NOT NULL CHECK (added_at_ms >= 0),
    ver           INTEGER NOT NULL CHECK (ver >= 1),
    row_mac       BLOB NOT NULL CHECK (length(row_mac) = 32)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS messages (
    contact_ik BLOB NOT NULL CHECK (length(contact_ik) = 32),
    msg_id     BLOB NOT NULL CHECK (length(msg_id) = 16),
    direction  TEXT NOT NULL CHECK (direction IN ('IN', 'OUT')),
    status     TEXT NOT NULL CHECK ((direction = 'IN' AND status = 'RECEIVED')
                                    OR (direction = 'OUT' AND status IN ('SENT', 'DELIVERED'))),
    ts_ms      INTEGER NOT NULL CHECK (ts_ms >= 0),
    body       BLOB NOT NULL CHECK (length(body) BETWEEN 29 AND 4124),
    row_mac    BLOB NOT NULL CHECK (length(row_mac) = 32),
    PRIMARY KEY (contact_ik, msg_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS messages_by_contact_ts ON messages (contact_ik, ts_ms);
```

### 1.3 Сводка по таблицам

| № | Таблица | Первичный ключ | `WITHOUT ROWID` | MAC строки | MAC состояния (строка `meta`) | Шифрование |
|---|---|---|---|---|---|---|
| 1 | `meta` | `name` | да | — (кроме `meta_mac`, см. 2.4) | — | `node_seed_blob` |
| 2 | `prekeys` | `(contact_id, key_id)` | да | `row_mac`, STATUS_MAC_KEY | `prekeys_state_mac` | `ciphertext` (закрытый X25519) |
| 3 | `alice_pool` | `(contact_id, key_id)` | **нет** (rowid) | `row_mac`, STATUS_MAC_KEY | `alice_pool_state_mac` | `ciphertext` (открытый X25519 контакта) |
| 4 | `epoch_keys` | `(contact_id, epoch_id)` | **нет** (rowid) | `row_mac`, STATUS_MAC_KEY | `epoch_keys_state_mac` | `ciphertext` (CK) |
| 5 | `time_floor` | `contact_id` | **нет** (rowid) | нет | нет | нет |
| 6 | `err_throttle` | `ik` | **нет** (rowid) | нет | нет | нет |
| 7 | `nonce_cache` | `(ik_a, nonce_a)` | да | нет | нет | нет |
| 8 | `rejected_contacts` | `(ik_a, nonce_a)` | да | нет | нет | нет |
| 9 | `bob_cooldown` | `ik_a` | да | нет | нет | нет |
| 10 | `msg_id_cache` | `(ik_s, msg_id)` | да | нет | нет | нет |
| 11 | `pending_requests` | `nonce_a` | да | нет | нет | нет |
| 12 | `outbound_pending` | `msg_id` | да | нет | нет | нет |
| 13 | `pending_hard_reset` | `ik_a` | да | `row_mac`, INTEGRITY_MAC_KEY (формат целостности 2) | `state_mac.pending_hard_reset` | нет (`request` открыт) |
| 14 | `send_queue` | `(contact_id, msg_id)` | да | `row_mac`, STATUS_MAC_KEY | `send_queue_state_mac` | `payload` |
| 15 | `contacts` | `ik`; `UNIQUE onion_index` | да | `row_mac`, STATUS_MAC_KEY | `contacts_state_mac` | `onion_address`, `display_name` |
| 16 | `messages` | `(contact_ik, msg_id)`; индекс `messages_by_contact_ts (contact_ik, ts_ms)` | да | `row_mac`, STATUS_MAC_KEY | **нет** | `body` |

Индексы в `sqlite_master` свежей базы (проверено): `sqlite_autoindex_alice_pool_1`, `sqlite_autoindex_epoch_keys_1`,
`sqlite_autoindex_time_floor_1`, `sqlite_autoindex_err_throttle_1`, `sqlite_autoindex_contacts_2` (UNIQUE
`onion_index`) и `messages_by_contact_ts`. В `sqlite_master.sql` SQLite хранит текст **без** `IF NOT EXISTS`
(`CREATE TABLE alice_pool (` …), с исходными пробелами и переводами строк.

Строки `meta` свежей базы (проверено; длины в байтах):

| `name` | Длина | Содержимое | Под `meta_mac` |
|---|---|---|---|
| `format_version` | 1 | `0x02` | да |
| `kek_salt` | 16 | соль Argon2id | да |
| `meta_mac` | 32 | HMAC (2.4) | — |
| `prekeys_state_mac` | 32 | MAC состояния | нет |
| `alice_pool_state_mac` | 32 | MAC состояния | нет |
| `epoch_keys_state_mac` | 32 | MAC состояния | нет |
| `send_queue_state_mac` | 32 | MAC состояния | нет |
| `contacts_state_mac` | 32 | MAC состояния | нет |
| `state_mac.pending_hard_reset` | 32 | MAC состояния (ключ целостности) | нет |
| `node_seed_blob` | 92 | только если `create(node_seeds=…)`; узлы из `core_entry` всегда с ним (`core_entry.py:1113`) | нет (`storage.py:378`) |

Версии отдельных таблиц определяются не `meta`, а набором колонок: `contacts` — по наличию `onion_index`
(`CONTACTS_FORMAT = 2`, `storage.py:3457-3471`); `messages` — все колонки `MESSAGES_COLUMNS` (`MESSAGES_FORMAT = 1`,
`storage.py:3800-3812`). Остальные таблицы протокола — проверка «таблица есть и содержит все колонки DDL»
(`storage.py:1660-1674`). Лишние колонки, таблицы и строки `meta` допускаются (проверено: база с лишней строкой `meta`,
лишней таблицей и лишней колонкой в `contacts` открывается).

---

## 2. Обёртки и MAC

### 2.1 Ключи (всё из KEK; в файл не пишутся)

```
KEK              = Argon2id(UTF-8(NFC(password)), kek_salt 16 B; m=65536 KiB, t=3, p=4, v=0x13) -> 32 B   storage.py:792-799
PRK_wrap         = HKDF-Extract(salt="myrtana-v2-keystore-wrap-v1", IKM=KEK)
PRK_mac          = HKDF-Extract(salt="myrtana-v2-keystore-mac-v1",  IKM=KEK)
STATUS_MAC_KEY   = HKDF-Expand(PRK_mac, "status-mac-v1", 32)                                               storage.py:813-818
META_MAC_KEY     = HKDF-Expand(PRK_mac, "meta-mac-v1", 32)
INTEGRITY_MAC_KEY= HKDF-Expand(PRK_mac, "integrity-mac-v2", 32)                                            storage.py:959-963
PRK_ct           = HKDF-Extract("myrtana-v2-contacts-v1", KEK)
K_field          = HKDF-Expand(PRK_ct, "contacts-field", 32);  K_blind = HKDF-Expand(PRK_ct, "contacts-blind-onion", 32)   storage.py:1156-1165
K_body           = HKDF-Expand(HKDF-Extract("myrtana-v2-messages-v1", KEK), "messages-body", 32)          storage.py:1279-1283
K_seed           = HKDF-Expand(HKDF-Extract("myrtana-v2-node-seed-wrap-v1", KEK), "node-seeds", 32)        storage.py:1398-1401
wrapper(c,kid)   = HKDF-Expand(PRK_wrap, c(32) ‖ Key_ID(4), 32)                    # info 36 B              storage.py:802-810
epoch_wrapper    = HKDF-Expand(PRK_wrap, "epoch-wrap\x00"(11) ‖ c(32) ‖ epoch_id(16), 32)   # info 59 B     storage.py:870-877
queue_wrapper    = HKDF-Expand(PRK_wrap, "queue-wrap\x00"(11) ‖ c(32) ‖ msg_id(16), 32)     # info 59 B     storage.py:1033-1043
```

Пароль: только `str`; NFC; пустой после NFC — `ValueError("password: empty")`; `bytes` — `ValueError("password: expected a str, not bytes")`;
одиночные суррогаты — `ValueError("password: cannot be encoded as UTF-8")` (`storage.py:774-789`). HKDF с пустой
солью в этих местах не встречается (все соли — метки).

`WRAP_INFO_EPOCH = b"epoch-wrap\x00"`, `WRAP_INFO_QUEUE = b"queue-wrap\x00"` (`storage.py:290-291`) — единственное
отличие формата 2 от формата 1 в байтах файлов: метки типа в начале `info` обёрток эпох и очереди. AAD блобов не
менялись (`BLOB_AAD_VERSION = 1`, `storage.py:253`).

### 2.2 Шифрование по таблицам (ChaCha20-Poly1305, nonce 12 B из CSPRNG)

| Таблица, поле | Ключ | AAD (байты по порядку) | Хранится | Где |
|---|---|---|---|---|
| `prekeys.nonce`, `prekeys.ciphertext` | `wrapper(contact_id, key_id)` | `"myrtana-v2-keystore-blob"`(24) ‖ `0x01` ‖ `key_id`(4) = 29 B | `nonce` и `ciphertext`(32+16) **в разных колонках** | `storage.py:1027-1028`, `:3989-3992` |
| `alice_pool.nonce`, `alice_pool.ciphertext` | **тот же** `wrapper(contact_id, key_id)` | **тот же** `_aad(key_id)` | как у `prekeys`; открытый ключ 32 B | `storage.py:2280-2283`, `:2415-2417` |
| `epoch_keys.nonce`, `epoch_keys.ciphertext` | `epoch_wrapper(contact_id, epoch_id)` | `contact_id`(32) ‖ `epoch_id`(16) ‖ BE16(`last_msg_index`) ‖ BE64(`last_active_ms`) ‖ BE64(`created_at_ms`) = 66 B, без метки | раздельно; CK 32+16 | `storage.py:2738-2742`, `:2687-2691` |
| `send_queue.payload` | `queue_wrapper(contact_id, msg_id)` | `"myrtana-v2-keystore-blob"` ‖ `0x01` ‖ `msg_id`(16) = 41 B | `nonce ‖ ct ‖ tag` одной колонкой (≥ 28 B); `NULL` для `EXPIRED` | `storage.py:1046-1050`, `:3302-3305` |
| `contacts.onion_address` | `K_field` | `"myrtana-v2-contacts-field"`(25) ‖ `0x01` ‖ `ik`(32) | `nonce ‖ ct ‖ tag`, ровно 90 B (адрес ASCII 62 B) | `storage.py:1191-1212` |
| `contacts.display_name` | `K_field` | `"myrtana-v2-contacts-field"` ‖ `0x02` ‖ `ik`(32) | `nonce ‖ ct ‖ tag`, 29..284 B (имя NFC, 1..64 кодовых точки, без Cc) | там же, `:1144-1153` |
| `messages.body` | `K_body` | `contact_ik`(32) ‖ `msg_id`(16) ‖ ASCII(`direction`: `IN`/`OUT`), без метки | `nonce ‖ ct ‖ tag`, 29..4124 B (текст 1..4096 B UTF-8) | `storage.py:1298-1343` |
| `meta.node_seed_blob` | `K_seed` | `"myrtana-v2-node-seed"`(20) ‖ BE64(1) (**8 байт**) | `nonce ‖ ct(64) ‖ tag`, ровно 92 B; открытый текст `ik_seed ‖ onion_seed` | `storage.py:1404-1435` |

**Находка: общая обёртка и AAD у `prekeys` и `alice_pool` (задача 207, перенесено как есть).** `alice_pool`
шифрует открытый ключ пула тем же ключом `wrapper(contact_id, key_id)` (`storage.derive_wrapper`, info 36 B без метки
типа) и тем же AAD `_aad(key_id)` = `"myrtana-v2-keystore-blob"` ‖ `0x01` ‖ `key_id`, что и `prekeys`
(`storage.py:2280-2283`, `:2415-2417` против `:3989-3992`, `:4022-4024`); `nonce`/`ciphertext` обеих таблиц не входят
в `row_mac`. Поэтому блоб строки `prekeys` с той же парой `(contact_id, key_id)` расшифровывается в строке
`alice_pool` и наоборот (длины открытого текста совпадают: 32 B). Метки типа формата 2 (`epoch-wrap\x00`,
`queue-wrap\x00`) эту пару не разделяют. По решению владельца 1 к задаче 203 формат переносится без изменений
(паритет с Python); исправление — отдельное решение владельца. Эксплуатируемость не проверялась. В Rust:
`myrtana_store::mac::alice_pool_wrapper` и `alice_pool_aad` вызывают `prekey_wrapper` и `prekey_aad` (одно место
для будущего разделения), находка повторена в doc-комментарии `alice_pool_wrapper`.

Слепой индекс: `contacts.onion_index = HMAC-SHA256(K_blind, "myrtana-v2-contacts-blind-onion" ‖ ASCII(канонический адрес))`
(`storage.py:1176-1188`); адрес перед этим проходит `_check_contact_onion` (нижний регистр, 56 base32, `.onion`,
версия 3, контрольная сумма).

### 2.3 MAC строк (HMAC-SHA256, 32 B; разделителей нет, кроме указанных префиксов длины)

Обозначения: BEn(x) — x в big-endian на n **бит**/8 байт, как указано в скобках; метка входит без завершающего нуля.
Внимание: в docstring `storage.py` запись «BE8» означает **1 байт** в `messages_row_mac` (`:1375`) и **8 байт** в
`seed_aad` (`:1405`). Ниже длины указаны явно.

| Таблица | Ключ | Тело HMAC по порядку | Где |
|---|---|---|---|
| `prekeys` | STATUS | `"myrtana-v2-keystore-row"`(23) ‖ `contact_id`(32) ‖ `key_id`(4) ‖ ASCII(`status`: `ACTIVE`/`DEPRECATED`/`USED`, 6/10/4 B) ‖ dep(9) ‖ `ver`(8 BE) ‖ used(9); dep/used = `00`+8×`00` если NULL, иначе `01` ‖ значение(8 BE) | `storage.py:825-850` |
| `alice_pool` | STATUS | `"myrtana-v2-alice-pool-row"`(25) ‖ `contact_id`(32) ‖ `key_id`(4) ‖ ASCII(`status`: `AVAILABLE`/`USED`/`DEPRECATED`) ‖ `ver`(8 BE) ‖ `received_at_ms`(8 BE) ‖ dep(9) | `storage.py:914-939` |
| `epoch_keys` | STATUS | `"myrtana-v2-epoch-row"`(20) ‖ `contact_id`(32) ‖ `epoch_id`(16) ‖ `last_msg_index`(2 BE) ‖ `last_active_ms`(8 BE) ‖ `created_at_ms`(8 BE) ‖ `ver`(8 BE) ‖ `nonce`(12) ‖ `ciphertext`(48) | `storage.py:880-905` |
| `send_queue` | STATUS | `"myrtana-v2-send-queue-row"`(25) ‖ `contact_id`(32) ‖ `msg_id`(16) ‖ ASCII(`status`: `WAITING_KEYS` 12 B / `EXPIRED` 7 B) ‖ `created_at_ms`(8 BE) ‖ `ver`(8 BE) ‖ (`00` если payload NULL, иначе `01` ‖ payload целиком) | `storage.py:1053-1090` |
| `contacts` | STATUS | `"myrtana-v2-contacts-row"`(23) ‖ `ik`(32) ‖ `onion_index`(32) ‖ `onion_address`(90) ‖ len(`display_name`)(4 BE) ‖ `display_name` ‖ `added_at_ms`(8 BE) ‖ `ver`(8 BE) | `storage.py:1244-1267` |
| `messages` | STATUS | `"myrtana-v2-messages-row"`(23) ‖ `contact_ik`(32) ‖ `msg_id`(16) ‖ len(dir)(**1 B**) ‖ ASCII(dir) ‖ len(status)(**1 B**) ‖ ASCII(status) ‖ `ts_ms`(8 BE) ‖ len(`body`)(4 BE) ‖ `body` | `storage.py:1369-1393` |
| `pending_hard_reset` | INTEGRITY | `"myrtana-v2-row"`(14) ‖ `0x02` ‖ `0x12` ‖ `"pending_hard_reset"`(18) ‖ `ver`(8 BE) ‖ `ik_a`(32) ‖ `nonce_a`(32) ‖ I64(`created_at_ms`) ‖ I64(`received_at_ms`) ‖ I64(`expires_at_ms`) ‖ `request`(171 или 3731); I64 — 8 B BE со знаком | `storage.py:979-1019` |

Что MAC строки **не** покрывает: `prekeys.nonce`/`ciphertext` (по замыслу, `storage.py:217`); `alice_pool.nonce_a`,
`alice_pool.nonce`, `alice_pool.ciphertext`. Таблицы 5–12 MAC не имеют.

Правила формы, проверяемые вместе с MAC (строка не проходит — та же ошибка, что и при несовпадении MAC):
`prekeys`: `USED` ⇔ `used_at_ms` не NULL (`:1698-1706`); `alice_pool`: `DEPRECATED` ⇔ `deprecated_at_ms` не NULL
(`:2098-2112`); `send_queue`: `WAITING_KEYS` ⇔ `payload` не NULL, payload ≥ 28 B (`:3128-3143`); `contacts` — длины
блобов (`:3474-3485`); целые — Python `int` в 0..2^63−1 (`ver` ≥ 1). Тип SQLite важен: `REAL` или `TEXT` в целой
колонке даёт «строка не проходит».

### 2.4 MAC состояния и `meta_mac`

```
state_mac(prefix, rows) = HMAC-SHA256(STATUS_MAC_KEY, prefix ‖ n (8 B BE) ‖ row_mac_1 ‖ … ‖ row_mac_n)   storage.py:853-867
```

| Строка `meta` | prefix | Порядок `row_mac` |
|---|---|---|
| `prekeys_state_mac` | `"myrtana-v2-keystore-prekeys-state"` | `ORDER BY contact_id, key_id` |
| `alice_pool_state_mac` | `"myrtana-v2-alice-pool-state"` | `ORDER BY contact_id, key_id` |
| `epoch_keys_state_mac` | `"myrtana-v2-epoch-state"` | `ORDER BY contact_id, epoch_id` |
| `send_queue_state_mac` | `"myrtana-v2-send-queue-state"` | `ORDER BY contact_id, msg_id` |
| `contacts_state_mac` | `"myrtana-v2-contacts-state"` | `ORDER BY ik` |
| `state_mac.pending_hard_reset` | `"myrtana-v2-state"` ‖ `0x02` ‖ `0x12` ‖ `"pending_hard_reset"`, ключ **INTEGRITY_MAC_KEY** | сортировка в коде по `ik_a` побайтно (`:990-1003`) |

Порядок — сравнение BLOB SQLite (`memcmp`, затем длина); ключи фиксированной длины, поэтому порядок однозначен.
Для пустой таблицы MAC = HMAC(prefix ‖ 8 нулевых байт); эти значения пишутся при создании (`storage.py:1543-1549`).

```
meta_mac = HMAC-SHA256(META_MAC_KEY, "myrtana-v2-keystore-meta"(24) ‖ format_version(1)
                       ‖ BE32(65536) ‖ BE32(3) ‖ BE32(4) ‖ BE32(0x13) ‖ BE32(32) ‖ kek_salt(16))   storage.py:948-954
```

Параметры Argon2id в файл не пишутся; они — константы кода, входящие в `meta_mac`.

### 2.5 Векторы (`crypto\v2\test_storage_kat.py`, строки 38-75; синтетические входы)

Входы:

```
PASSWORD     = значение здесь не приводится — см. `crypto\v2\test_storage_kat.py`, строка 38 (не-ASCII для проверки UTF-8)
SALT         = 00 01 … 0f                          (39)
CONTACT      = 20 21 … 3f   (32 B)                 (40)
KEY_ID       = 00 00 00 07                         (41)
PREKEY       = 40 41 … 5f                          (42)
NONCE_PREKEY = 60 61 … 6b                          (43)
IK_SEED      = 80 … 9f;  ONION_SEED = a0 … bf;  NONCE_SEED = c0 … cb   (44-46)
MSG_ID       = 70 … 7f  (16 B);  NONCE_SQ = d0 … db;  SQ_PLAIN = b"KAT payload 116";  SQ_CREATED_MS = 1700000000000  (47-50)
```

Ожидаемые значения (hex):

```
KEK_HEX            0e7e88193648781b10b324b43f13877d27406d429cae0cb629fad1f87187f113
WRAP_HEX           8adaeeb9d7c5b08845c2ef62d12f483572f25143e44a2b2c081578827a7872c3
PREKEY_CT_HEX      2d9c3acdd8ca4636c73865f3de0c42d61503d90c2bd795f04270ec7378912b82a67d77a3e9a971f8cc78ca44d42dacc9
STATUS_MAC_KEY_HEX 80c4100b04bdb34d0111ddf5a9ffa10f68a71ad8d9f22c097030951467a2183e
META_MAC_KEY_HEX   cd8b63d777f8b285852fc186d350b3d2d9e45b4a06351dcb6b7f9e1113b7a2ff
ROW_MAC_HEX        9cee5cc483240c3ffe8c4af6850cf5abe598dbf41769aa209e7cc3d1893a901a   (ACTIVE, ver 1, без меток)
STATE_MAC_HEX      9d9673aaf5765be107646a7bd071c233511eed7b3096a2d974e3acf8dc1911cc   (одна строка)
META_MAC_HEX       99dceb42024260d2bf9b7db773861a4e88f5433ade859e12dc4082fd70f91cd0   (format 2)
SEED_BLOB_HEX      c0c1c2c3c4c5c6c7c8c9cacb3d2e478d2899ecb50b1e59b0640885953b9a868c20e9cb9b261189e00c92b090f7abe942f2a0803685f522cd9b8145a769c360d519921584bf018a1e5045136f8b16ae34325e95904171775fde88d57a
SQ_WRAP_HEX        373d58b249c197e1be87fe161946acb75096130e5f3bd2ce4df44b651849a456   (format 2, queue-wrap)
SQ_BLOB_HEX        d0d1d2d3d4d5d6d7d8d9dadbf67d1cb37fbfba292fd5d888b6d6f388812a23bec85f7a47ce4a96ff38493e
SQ_ROW_MAC_HEX     94a42574da4895dcc755adaf18bb01c01e0f4827cd0ab7c00179f41c9891dcb2
SQ_STATE_MAC_HEX   d4e5286ffab707192b0099157739910d6e3e88d061bf9fa0dff147641ba55807
EPOCH_WRAP_HEX     0756914f3139e656499dacd2fa5a941ea3c107510a43fb8be500b19bf25671ab   (epoch-wrap, epoch_id = MSG_ID)
UNTAGGED_WRAP_HEX  e77fb1d2c50abfeaf69727bda635d6ddb36f35a036a3750cdc26a1fba1373d1e   (формат 1, отрицательный контроль)
```

Покрытие KAT: KEK, обёртка предключа, блоб предключа, `row_mac`/`state_mac` `prekeys`, `meta_mac`, `node_seed_blob`,
`send_queue` (обёртка, блоб, `row_mac`, `state_mac`), обёртка эпохи. **Нет KAT** для: блоба и `row_mac`
`epoch_keys`, `alice_pool`, `contacts` (K_field, K_blind, блобы, `onion_index`, `row_mac`), `messages` (K_body,
`body`, `row_mac`), `pending_hard_reset` (INTEGRITY_MAC_KEY, `row_mac`, `state_mac`), пустых `state_mac`
(значения при создании), `send_queue` в статусе `EXPIRED`, `prekeys` с метками `deprecated_at_ms`/`used_at_ms`.
Формулы этих частей проверяются тестами Python (`test_storage.py`, `test_alice_pool.py`, `test_b2_110.py`,
`test_b2_113.py`, `test_b2_114.py`, `test_t137_messages.py`), но без зафиксированных hex-значений. Эти векторы
нужно сгенерировать до 4.2 (см. раздел 8).

---

## 3. Версия и отказы

### 3.1 Порядок проверок `KeyStore.open` (`storage.py:1568-1657`)

1. `normalize_password` — `ValueError` (до файла).
2. Нет файла (`os.path.isfile`) — `StorageError("storage file not found")`. Файл не создаётся.
3. `SELECT name, value FROM meta`; ошибка SQLite — `CorruptedStoreError("metadata cannot be read")`.
4. Форма: `format_version` 1 B, `kek_salt` 16 B, `meta_mac` 32 B, все `bytes` — иначе `CorruptedStoreError("metadata: invalid form")`.
5. `1 <= format_version < 2` — `StorageVersionError("storage version changed, create a new node")`; любое другое ≠ 2 (в т.ч. 0, 3, 255) — `CorruptedStoreError("metadata: unknown format version")`. **До вывода KEK** (Argon2 не запускается).
6. KEK, `meta_mac` — несовпадение: `WrongPasswordError("password does not match or the metadata was changed")` (неверный пароль и подмена соли/MAC/версии неразличимы).
7. `prekeys`: все строки без раннего выхода, затем `prekeys_state_mac`.
8. `alice_pool`: строки, затем состояние.
9. `epoch_keys`: строки, затем состояние.
10. `pending_hard_reset`: строки, затем состояние (ключ целостности).
11. `send_queue`: строки, затем состояние.
12. `contacts`: версия таблицы, **сначала состояние, потом строки**; плохая строка **не отказывает**, а пишет одно событие `STORE_INTEGRITY_FAILED` на строку и пропускается при чтении (`storage.py:3498-3522`).
13. `messages`: только версия таблицы; строки при открытии не проверяются (проверка при чтении).
14. Наличие всех таблиц и колонок `PROTOCOL_A_SCHEMA`.
15. Если передан `now_ms` — сборка мусора `collect_all(now_ms, at_init=True)` в одной транзакции (это **запись** при открытии; `protocol_a.open_store` передаёт `now_ms`, `node_layer` — нет).

Любой `CorruptedStoreError`/`RowMacError` при открытии — ровно одно событие `STORE_INTEGRITY_FAILED` (логгер
`myrtana.protocol`, WARNING, только код) и флаг `_myrtana_integrity_event_written` на исключении
(`storage.py:1590-1596`). Соединение закрывается, KEK затирается.

### 3.2 Классы ошибок (`storage.py:580-732`)

`StorageError` ← `WrongPasswordError`, `RowMacError(table=…)`, `CorruptedStoreError` ← `StorageVersionError`,
`KeyNotFoundError`, `KeyExistsError`. `RowMacError.table` ∈ {`prekeys`, `epoch_keys`, `alice_pool`,
`pending_hard_reset`, `send_queue`, `contacts`, `messages`, None}. Порча блоба предключа или пула Алисы даёт
`cryptography.exceptions.InvalidTag`, а не `StorageError` (`storage.py:4018-4024`, `:2412-2417`).

### 3.3 Тексты ошибок дословно

Открытие и метаданные:

| Ситуация | Исключение и текст | Строка |
|---|---|---|
| файла нет | `StorageError: storage file not found` | 1603 |
| `create` на существующий файл | `StorageError: storage file already exists` | 1523 |
| пустой файл 0 байт, случайные байты, нет таблицы `meta` | `CorruptedStoreError: metadata cannot be read` | 1610 (проверено) |
| схема есть, строк `meta` нет | `CorruptedStoreError: metadata: invalid form` | 1617 (проверено) |
| `format_version` = 1 | `StorageVersionError: storage version changed, create a new node` | 1620 (проверено) |
| `format_version` ∉ {1, 2} | `CorruptedStoreError: metadata: unknown format version` | 1622 (проверено для 0, 3, 255) |
| неверный пароль / подмена `kek_salt`/`meta_mac` | `WrongPasswordError: password does not match or the metadata was changed` | 1628 |
| нет таблицы протокола | `CorruptedStoreError: protocol table is missing` | 1669 (проверено: `DROP TABLE time_floor`) |
| нет колонки | `CorruptedStoreError: protocol table column is missing` | 1672 |
| ошибка чтения схемы | `CorruptedStoreError: database schema cannot be read` | 1674 и др. |
| `contacts` версии 1 / неизвестной | `CorruptedStoreError: address book: unsupported table format version` | 3510 |
| `messages` нет или другой набор колонок | `CorruptedStoreError: conversation: unsupported table format version` | 3819 (проверено) |
| ошибка раскладки в методе | `CorruptedStoreError: table layout does not match the format` | 722 |

MAC (N — число плохих строк):

| Таблица | Строки при открытии | Состояние не совпало | Строки `meta` нет | Запись состояния: строка не обновлена |
|---|---|---|---|---|
| `prekeys` | `row MAC does not match (rows: N)` | `state MAC of the prekey table does not match` | **тот же текст «does not match»** (проверено) | `state MAC of the prekey table is missing` |
| `alice_pool` | `MAC of an Alice's pool row does not match (rows: N)` | `state MAC of Alice's pool table does not match` | «does not match» (проверено) | `state MAC of Alice's pool table is missing` |
| `epoch_keys` | `row_mac epoch_keys does not match (rows: N)` | `state MAC of the epoch table does not match` | «does not match» (проверено) | `state MAC of the epoch table is missing` |
| `pending_hard_reset` | `pending_hard_reset row MAC does not match (rows: N)` | `state MAC of the pending_hard_reset table does not match` | «does not match» (проверено) | `state MAC of the pending_hard_reset table is missing` |
| `send_queue` | `send queue row MAC does not match (rows: N)` | `state MAC of the send queue does not match` | `state MAC of the send queue is missing` (проверено) | `state MAC of the send queue is missing` |
| `contacts` | не отказ (событие на строку) | `state MAC of the address book does not match` | `state MAC of the address book is missing` (проверено) | `state MAC of the address book is missing` (`:3566`) |

Прочие тексты при чтении/записи (не при открытии): `row MAC does not match`, `prekey row not updated`,
`row_mac epoch_keys does not match: the row was changed`, `epoch blob cannot be decrypted (AAD or wrapper)`,
`epoch row not updated`, `send queue row MAC does not match`, `send queue payload cannot be decrypted`,
`send queue row not updated`, `send queue rows not deleted`, `address book field: invalid form`,
`address book field cannot be decrypted`, `address book row not updated`, `address book row not deleted`,
`message: invalid form`, `message cannot be decrypted`, `conversation row MAC does not match`,
`conversation row not updated`, `MAC of the Alice's pool row status does not match`, `pool row not deleted`,
`pool status is not AVAILABLE`, `pool transition {old} → {new} failed`, `pending_hard_reset row not updated`,
`USED without used_at_ms`, `row_mac: invalid form` и аналоги с именем таблицы; `StorageError`:
`storage is closed`, `row version counter exhausted`, `node seeds blob: invalid length`,
`node seeds blob cannot be decrypted`, `… is written only inside transaction()`; `KeyNotFoundError`:
`pair (contact, Key_ID) not found`, `epoch state not found`, `send queue row not found`, `pool key not found`,
`pool is empty: no AVAILABLE`; `KeyExistsError`: `pair (contact, Key_ID) is already written`,
`send queue row is already written`, `message already written`. Полный список — `Grep "raise .*Error\("` по `storage.py`.

### 3.4 Пустая база

- Файл 0 байт: SQLite считает его пустой базой; `open` — `metadata cannot be read`; файл остаётся 0 байт (проверено).
- Свежая база после `create`: все таблицы пусты, `state_mac` = MAC пустых таблиц; открывается; без `node_seed_blob`
  `node_seeds()` возвращает `None` (не ошибка).
- Узел-маркер (`node_marker.looks_like_store`, `node_marker.py:157-185`) считает файл базой при наличии заголовка
  SQLite, таблиц `meta`, `prekeys` и строк `format_version`, `kek_salt`, `meta_mac` (значения не читаются; режим
  `mode=ro`).

---

## 4. Права доступа

### 4.6.1 Windows (задача 161)

`KeyStore.create` (`storage.py:1529-1533`): `connect` создаёт файл, `BEGIN IMMEDIATE`, затем
`_restrict_to_current_user(path)` — **до** записи таблиц и ключевого материала.

- SID: `%SystemRoot%\System32\whoami.exe /user /fo csv /nh`, последний `S-1-…` из вывода, кеш на процесс (`storage.py:649-662`).
- ACL: `%SystemRoot%\System32\icacls.exe <path> /inheritance:r /grant:r *<SID>:(F)` (`storage.py:665-687`); `CREATE_NO_WINDOW`, таймаут 30 с.
- Итог (проверено на файле, созданном `KeyStore.create`): одна явная запись `<машина>\<пользователь>:(F)`, без `(I)`, без `SYSTEM`/`Administrators`.
- **Fail-open**: если `whoami`/`icacls` недоступны, ошибка, таймаут или ФС без ACL (FAT32/exFAT) — одна запись WARNING `Could not restrict the new key store file to the current user` (`STORE_ACL_FAILED`), создание продолжается, возвращается False.
- При **открытии** ACL не проверяется и не меняется; существующие файлы не трогаются.
- Папка: `core_entry._ensure_store_dir` — `os.makedirs(folder, exist_ok=True)` (`core_entry.py:1001-1008`), права папки не меняются.
- Боковые файлы (`keys.sqlite-journal`) создаются SQLite с наследуемыми правами; удаляются после транзакции (режим `delete`).

### 4.6.2 POSIX

В Python **ничего**: `_restrict_to_current_user` при `os.name != "nt"` сразу возвращает True (`storage.py:670-671`);
`chmod`/`umask` для базы и папки нет; права — по `umask` процесса (обычно 0644 файл / 0755 папка). Требование
`PORT-STEPS.md` 4.6 «каталог и файл 0600» — новое для Rust, не паритет с Python (и для каталога 0600 означает
отсутствие `x`, каталог станет непроходимым; вероятно, имелось в виду 0700 для каталога). См. раздел 9.

---

## 5. Один писатель

### 5.1 Что делает Python

- **В ядре блокировки файла нет.** `storage.py` и `core_entry.py` не берут мьютекс и не используют `flock`. Внутри
  процесса: один поток-владелец `KeyStore` (`node_layer.py:1-17`, `ThreadPoolExecutor(max_workers=1)`), договор
  «один поток на хранилище» (`storage.py:1465-1469`). Между процессами — только блокировки SQLite (`BEGIN IMMEDIATE`,
  busy timeout 5 с).
- **Блокировка узла берёт окно** (`ui_node_select.py:463-501`), процесс окна, не процесс ядра. `node_lock.py`:
  - `acquire(node_id)`: именованный мьютекс `Local\Myrtana-node-<node_id>` (`CreateMutexW(NULL, FALSE, name)`, затем
    `WaitForSingleObject(h, 0)`; `WAIT_OBJECT_0` или `WAIT_ABANDONED` — владеем; иначе `CloseHandle` и `None`).
    `node_id` — 32 hex из `myrtana.id`; если не подходит под `^[A-Za-z0-9_-]{1,128}$` — заменяется SHA-256 hex.
  - `acquire_folder(folder)`: `Local\Myrtana-folder-<первые 32 hex SHA-256(lower(normpath(abspath(strip(folder)))) в UTF-8)>` — для создаваемого узла и узла без маркера.
  - Реестр в процессе (`_held`) отказывает повторному захвату в том же процессе (мьютекс Windows рекурсивен для потока).
  - Освобождение — `ReleaseMutex` + `CloseHandle`, из того же потока. ОС освобождает мьютекс при смерти процесса.
  - Без `node_id` или не на Windows — «пустой» токен, который ничего не блокирует (кроме реестра процесса).
  - Ничего не пишется в папку узла.
- Ключ блокировки — **идентификатор узла**, не путь к файлу: копия папки с тем же `myrtana.id` тоже блокируется.

### 5.2 Что нужно в Rust

- `myrtana-lock` (Windows): те же имена объектов (`Local\Myrtana-node-…`, `Local\Myrtana-folder-…`), та же функция
  `folder_hash` и та же замена небезопасного `node_id` хешем — иначе окно Python и Rust-процесс не исключат друг друга.
  `CreateMutexW` + `WaitForSingleObject(…, 0)`, обработка `WAIT_ABANDONED` как владения, реестр в процессе.
- Ядро Rust: один владелец соединения (`!Sync` или один поток/актор), `BEGIN IMMEDIATE` на каждую запись, busy timeout
  не меньше 5 с (как Python) или явное решение.
- Кто берёт мьютекс в связке «окно Python + ядро Rust» (этап 7.6): по текущему коду — окно; ядру Rust брать тот же
  мьютекс нельзя, иначе окно его же не получит (или получит отказ). Вопрос к владельцу (раздел 10).
- POSIX: `flock` — этап 7, здесь не делается. В Python на POSIX межпроцессной блокировки узла нет вовсе.

---

## 6. Транзакции и порядок записи

### 6.1 Создание (`storage.py:1509-1565`) — **не атомарно целиком**

1. Проверки пароля и семян; отказ, если файл существует.
2. Соль (16 B CSPRNG), KEK, ключи MAC (до создания файла; Argon2 ~0,2–0,5 с).
3. `connect` (файл создан, 0 байт) → `BEGIN IMMEDIATE` → ACL (4.6.1).
4. `executescript(_SCHEMA)` — **сначала неявный COMMIT открытой транзакции**, далее каждый `CREATE` в автокоммите;
   затем `executescript(PROTOCOL_A_SCHEMA)` так же.
5. `BEGIN IMMEDIATE` → `INSERT` 9 строк `meta` (+ `node_seed_blob`) → `COMMIT`.

Сбой между 4 и 5: файл со схемой (полной или частичной) без строк `meta`. Открытие — `metadata: invalid form` (или
`metadata cannot be read`, если нет `meta`), повторный `create` — `storage file already exists`. Исключение внутри
Python: `core_entry._store_from_mnemonic_and_open` удаляет созданные файлы (`keys.sqlite`, `-journal`, `-wal`, `-shm`,
кроме существовавших до команды; `core_entry.py:985-998`, `:1112-1117`). При падении процесса или питания удаления нет.

### 6.2 Запись в таблицы с MAC состояния

Шаблон (`_prekeys_write` `storage.py:1752-1781`; `_alice_write`, `_epoch_write` `:2622-2651`, `_phr_write`,
`_sq_tx` `:3216-3243`, `_ct_tx`):

- Вне `transaction()`: свой `BEGIN IMMEDIATE` (если соединение не в транзакции) → проверка MAC состояния по файлу →
  запись строк (с `row_mac`, `ver+1`, `UPDATE … WHERE ver = old`) → пересчёт MAC состояния и `UPDATE meta`
  (`rowcount != 1` → `RowMacError «… is missing»`) → `COMMIT`; любое исключение → `ROLLBACK`.
- Внутри `transaction()` (`storage.py:1827-1882`): MAC состояния таблицы проверяется перед первой записью в неё,
  флаг «грязная»; пересчёт **один раз перед COMMIT** в порядке: `prekeys`, `alice_pool`, `pending_hard_reset`,
  `epoch_keys`, `send_queue`, `contacts`. Сбой пересчёта или COMMIT (например `SQLITE_BUSY`) → `ROLLBACK`, исключение наружу.
- Вложенных транзакций нет (вложенный `BEGIN` — ошибка SQLite).
- Обязательно внутри `transaction()`: `epoch_put`, `alice_store_pool`, `alice_take_available_in_tx`,
  `mark_prekey_used`, переходы пула; иначе `StorageError`.
- `messages` (`_msg_tx`, `:3838-3854`): своя транзакция или текущая; MAC состояния нет.
- Таблицы 5–12 пишет `protocol_a.py` через `protocol_a_db()` (то же соединение), в транзакции `transaction()` или в
  автокоммите — без MAC.
- Сборка мусора `collect_all` — одна транзакция на все три таблицы (`storage.py:4210-4228`).

### 6.3 Сбой посередине

- SQLite-журнал `delete`: незавершённая транзакция откатывается при следующем открытии; строка и её MAC состояния
  меняются в одной транзакции, поэтому рассинхронизации «строка без state_mac» после отката нет.
- Остаточный риск (описан в коде): откат всей таблицы вместе со строкой `meta` без KEK не обнаруживается
  (`storage.py:110-111`, `:3116`, `:3445`); `messages` не защищена от удаления/отката строк (`:3793-3795`).

---

## 7. Совместимость Python ↔ Rust

### 7.1 Что Rust обязан писать байт-в-байт как Python

- DDL (раздел 1.2) — тексты в `sqlite_master` (если сравнение идёт по тексту; Python сам проверяет только наличие
  таблиц и колонок).
- Все строки `meta` из 1.3; `format_version` = `0x02`; `meta_mac`, `kek_salt`.
- Все формулы раздела 2: ключи, `info`, AAD, тела MAC, порядок сортировки для `state_mac`.
- Значения `status`/`direction` — точные ASCII-строки; целые — SQLite `INTEGER` (не `REAL`, не `TEXT`); BLOB —
  SQLite `BLOB` (не `TEXT`): Python отвергает `str` там, где ждёт `bytes`.
- `ver` = 1 при вставке, +1 на каждое изменение; `created_at_ms` эпохи не меняется при перезаписи.
- `secure_delete = ON` на соединении (не влияет на чтение, но влияет на остаточные данные).

### 7.2 Поля, которые Python читает и которые Rust не должен менять без пересчёта

`meta.format_version`, `kek_salt`, `meta_mac` (меняются только вместе — фактически никогда), все шесть строк
`*_state_mac`, `node_seed_blob`; во всех таблицах с MAC — каждая колонка, входящая в тело MAC (раздел 2.3), и
`ver`; `prekeys.nonce`/`ciphertext`, `alice_pool.nonce`/`ciphertext` (не под MAC, но под AEAD с ключом по
`(contact_id, key_id)`); имена таблиц и колонок (Python проверяет наличие). Rust не должен: переходить на WAL без
решения (Python откроет, но появятся `-wal`/`-shm` и смена `journal_mode` сохраняется в файле), ставить
`user_version`/`application_id` без решения (Python их игнорирует — это безопасно, но это изменение формата),
добавлять `NOT NULL` колонки без значения по умолчанию (`INSERT` Python перечисляет колонки и упадёт).

### 7.3 Сценарии проверки (на копиях баз, синтетические пароли)

| № | Сценарий | Ожидание |
|---|---|---|
| C1 | Python `create` → Rust `open` | открывается; `node_seeds` совпадают; все `state_mac` сходятся |
| C2 | Rust `create` → Python `open` | открывается; `sqlite_master` равен по таблицам/колонкам (и тексту, если выбрано); `meta` — те же имена и длины |
| C3 | Python пишет все типы строк (предключи ACTIVE/DEPRECATED/USED, пул, эпохи, очередь WAITING/EXPIRED, контакты, сообщения IN/OUT, hard reset 171 и 3731) → Rust читает и расшифровывает | значения равны |
| C4 | То же в обратную сторону (Rust пишет → Python читает) | значения равны; Python `open(now_ms)` проходит |
| C5 | Чередование: Python пишет, Rust меняет статус/эпоху/переименование, Python открывает | `ver`, `row_mac`, `state_mac` согласованы |
| C6 | Отказы: `format_version` 0/1/3, порча байта каждого `row_mac`, удаление каждой строки `*_state_mac`, пустой файл, нет `meta`, нет таблицы, `contacts` v1 | Rust: тот же класс и тот же текст, что в 3.3; тот же порядок проверок (3.1) |
| C7 | Неверный пароль на базе Python и Rust | `WrongPasswordError`-эквивалент, текст как в 3.3 |
| C8 | Обмен блобами между строками/таблицами (проверка AAD и ключей) | те же решения «принять/отклонить», что у Python |
| C9 | Повреждённая строка `contacts` | открытие проходит, событие на строку, строка пропускается в списке |

---

## 8. План подзадач этапа 4

Нумерация — по постановке задачи 203. Соответствие с `PORT-STEPS.md` — в скобках. Все векторы — синтетические,
генерируются Python-кодом ревизии `b5dd3b9865a96a2a`, кладутся в `myrtana-rs\vectors\` с записью в `MANIFEST.sha256`.

### 4.1 Схема и DDL (PORT-STEPS 4.1)

- Содержание: константы DDL дословно (раздел 1.2), создание базы, `secure_delete`, без криптографии. Проверка
  раскладки при открытии (наличие таблиц/колонок, версии `contacts` и `messages`) относится к шагу 4.3 (чтение), а не
  к 4.1 — как в `PORT-STEPS.md` и постановке 203.
- Создание файла: схема строится во временном файле `<имя>.tmp-<16 hex>` в том же каталоге, затем файл публикуется
  жёсткой ссылкой (`hard_link`), а не `rename`. Существующий файл не перезаписывается (`storage file already exists`,
  в том числе при гонке: файл, появившийся между проверкой и ссылкой, остаётся нетронутым). На файловой системе без
  жёстких ссылок создание отказывает; отката к `rename` нет (он перезаписал бы существующий файл).
- Приёмка: дамп `SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY name` у базы Rust равен дампу базы
  Python; `PRAGMA table_info` всех 16 таблиц равен. Отказы раскладки (`protocol table is missing`,
  `protocol table column is missing`, `address book: unsupported table format version`,
  `conversation: unsupported table format version`) — приёмка шага 4.3.
- Векторы: `keystore_schema_v2.txt` (дамп `sqlite_master` и `table_info` свежей базы Python). Набор «испорченных
  раскладок» (DROP каждой таблицы, DROP колонки, `contacts` v1) с ожидаемым текстом — для шага 4.3.

### 4.2 MAC и обёртки (Opus) (PORT-STEPS 4.2, 4.3, части 4.4, 4.5)

- Содержание: вывод всех ключей из KEK, все `info`/AAD, шифрование блобов всех таблиц, `row_mac` всех 7 таблиц,
  `state_mac` (6 строк `meta`), `meta_mac`, слепой индекс, `node_seed_blob`; затирание ключей (`zeroize`).
- Приёмка: побайтовое совпадение со всеми значениями `test_storage_kat.py` (2.5) и с новыми KAT; отрицательные:
  подмена `key_id` в AAD, блоб в чужой строке/поле/направлении, формат 1 (`UNTAGGED_WRAP_HEX` ≠ обёрток формата 2).
- Векторы (нужно создать): `keystore_kat_v2.json` — существующие 15 значений из `test_storage_kat.py` плюс:
  `epoch_keys` (обёртка, AAD, блоб, `row_mac`, `state_mac`); `alice_pool` (блоб, `row_mac` для AVAILABLE/USED/
  DEPRECATED, `state_mac`); `contacts` (K_field, K_blind, `onion_index`, блобы адреса и имени, `row_mac`,
  `state_mac`); `messages` (K_body, `body`, `row_mac` для IN/RECEIVED, OUT/SENT, OUT/DELIVERED);
  `pending_hard_reset` (INTEGRITY_MAC_KEY, `row_mac` для 171 и 3731, `state_mac`, отрицательные значения I64);
  `prekeys` с `deprecated_at_ms` и `used_at_ms`; `send_queue` EXPIRED; MAC пустых таблиц (значения при создании).
  Желательно получить значения независимой сборкой (как в `test_storage_kat.py`), а не вызовом функций `storage.py`.

### 4.3 Чтение (PORT-STEPS 4.3, часть 4.4, 4.5)

- Содержание: проверка раскладки при открытии (таблицы/колонки, версии `contacts` и `messages`; перенесено из 4.1),
  `open` с порядком проверок 3.1, классы ошибок 3.2, тексты 3.3, одно событие `STORE_INTEGRITY_FAILED`,
  чтение всех таблиц с проверкой MAC строки и состояния как в Python (в т.ч. особые случаи `contacts` и `messages`).
- Приёмка: базы Python (C1, C3) открываются и читаются Rust; матрица отказов C6/C7 — те же класс, текст и событие.
- Векторы: набор баз `keystore_read_*.sqlite` от Python (пустая свежая, наполненная всеми типами строк, по одной на
  каждый отказ) с паролем-тестом и ожидаемым результатом в JSON. Нужны фиксированные соль и nonce (подмена
  `os.urandom`, как в `test_storage_kat.py`), чтобы файлы были воспроизводимы.

### 4.4 Запись (PORT-STEPS часть 4.3–4.5)

- Содержание: `create` (порядок 6.1, решение о неатомарности — раздел 10), все операции записи с `ver`, `row_mac`,
  `state_mac`, транзакционная модель 6.2 (`BEGIN IMMEDIATE`, пересчёт перед `COMMIT`, `ROLLBACK` при сбое,
  `UPDATE … WHERE ver = old`), сборка мусора.
- Приёмка: при фиксированных соли и nonce база Rust после сценария записи даёт те же строки, что база Python после
  того же сценария (сравнение `SELECT *` всех таблиц); сбой посередине (инъекция ошибки перед `COMMIT`) не меняет
  файл; C2, C4, C5 проходят.
- Векторы: сценарий записи (последовательность операций с входами и ожидаемым дампом таблиц после каждого шага),
  генерируемый Python.
- Проект записи (транзакции, пересчёт MAC, сбои, отличия от Python, тестовый план) — раздел 12 (задача 211).

### 4.6 Права доступа (PORT-STEPS 4.6)

- Содержание: Windows — DACL нового файла: защищённый (без наследования), одна запись ACE «полный доступ» для SID
  текущего пользователя, до записи схемы; поведение при отказе (fail-open с одним предупреждением, как в Python,
  или отказ — решение владельца). POSIX — по решению владельца (раздел 9).
- Приёмка: `icacls keys.sqlite` для файла Rust даёт одну строку `<пользователь>:(F)` без `(I)` — как у Python
  (проверено в этой задаче); отсутствие `Everyone`, `BUILTIN\Users`, `SYSTEM`, `Administrators`; SID записи равен SID
  токена процесса; путь отказа не пишет путь и текст исключения в журнал.
- Векторы: не криптографические; эталонный вывод `icacls` (шаблон) и список запрещённых SID.

### 4.8 Блокировка писателя, Windows (PORT-STEPS 4.8, только Windows)

- Содержание: `myrtana-lock` по 5.2: имена мьютексов, `folder_hash`, `WAIT_ABANDONED`, реестр в процессе,
  освобождение в потоке-владельце.
- Приёмка: Python-процесс держит `node_lock.acquire(id)` → Rust не получает; и наоборот; то же для
  `acquire_folder`; после завершения процесса-владельца захват проходит; повторный захват в том же процессе — отказ.
  Совпадение `folder_hash` и `mutex_name` с Python на наборе путей и идентификаторов.
- Векторы: `node_lock_names.json` — пары (`node_id` → имя мьютекса), включая небезопасные id; (папка → hash),
  включая регистр, `..`, завершающий `\`, пробелы по краям, не-ASCII.

### 4.7 Сквозная проверка Python ↔ Rust (PORT-STEPS 4.7)

- Содержание: сценарии C1–C9 на копиях баз, скрипт (Python-сторона — через `storage.py`, Rust-сторона —
  `myrtana-cli` или тестовый бинарь).
- Приёмка: все сценарии зелёные в обе стороны; критерий этапа из `PORT-STEPS.md` («повреждённая база даёт отказ без
  создания новой личности») — проверка, что ни один отказ `open` не приводит к `create`.
- Векторы: все из 4.1–4.8 плюс эталонные базы Python.

Вне этих семи подзадач остаются пункты `PORT-STEPS.md` 4.9 (`node_marker.py`, `node_list.py`) и 4.10
(`contacts_file.py`) — их нужно либо добавить как 4.8/4.9, либо явно перенести (раздел 9).

---

## 9. Расхождения Python ↔ `PORT-STEPS.md` (этап 4)

| № | `PORT-STEPS.md` | Python (факт) |
|---|---|---|
| D1 | 4.1: таблицы `meta`, `prekeys`, `alice_pool`, `epoch_keys`, `send_queue`, `contacts`, `messages`, `state_mac` | 16 таблиц; `state_mac` — не таблица, а 6 строк `meta`; пропущены `time_floor`, `err_throttle`, `nonce_cache`, `rejected_contacts`, `bob_cooldown`, `msg_id_cache`, `pending_requests`, `outbound_pending`, `pending_hard_reset` |
| D2 | 4.1: «`CREATE` совпадает по `sqlite_master`» | Python не сравнивает тексты, проверяет только наличие таблиц и колонок; в `sqlite_master` нет `IF NOT EXISTS`; 4 таблицы с rowid, 12 `WITHOUT ROWID`. Статус после 209: строгая проверка DDL в Rust удалена, паритет с Python (см. D16) |
| D3 | 4.2: «AAD (префикс, метка поля, `ik`)», `WRAP_INFO_EPOCH`, `WRAP_INFO_QUEUE` | AAD шесть разных видов (2.2); два из них без метки (эпохи, сообщения); у семян — BE64 версии; `alice_pool` использует обёртку и AAD предключей |
| D4 | 4.2: проверка «`test_storage_kat.py` — байт-в-байт» | KAT покрывает только предключи, `meta_mac`, семена, очередь, обёртку эпохи; для эпох, пула, контактов, сообщений, hard reset KAT нет |
| D5 | 4.3: «изменение одной строки даёт отказ с тем же текстом» | `contacts`: порча строки при открытии не отказ (событие и пропуск); `messages`: строки при открытии не проверяются; при отсутствии строки `*_state_mac` тексты разные по таблицам («does not match» vs «is missing»). Статус событий: в Rust реализовано (`IntegrityEvent`, события плохих строк `contacts` собираются при открытии, без отказа); Python пишет событие на каждую плохую строку |
| D6 | 4.3 перечисляет `row_mac`, `state_mac` | есть второй ключ MAC — INTEGRITY_MAC_KEY и формат целостности 2 для `pending_hard_reset` (с меткой таблицы и I64 со знаком) — в `PORT-STEPS.md` не упомянут |
| D7 | 4.4: проверка `test_contacts*` | `test_contacts_export_import.py`, `test_contacts_list_command.py` — про файл экспорта и команду окна; таблицу `contacts` проверяют `test_b2_address_book.py`, `test_b2_113.py`, `test_b2_open_row.py`, `test_b2_is_known.py` |
| D8 | 4.5: «метка `messages-body`, `MESSAGES_FORMAT = 1`» | верно; дополнительно: версия по набору колонок, текст отказа `conversation: unsupported table format version` (docstring `storage.py:197` и `:267` пишет `messages:`/`chat:` — расходится с кодом) |
| D9 | 4.6: POSIX «каталог и файл 0600» | Python на POSIX права не меняет вовсе; на Windows папку не ограничивает; для каталога 0600 непригоден (нужен `x`) |
| D10 | 4.6: Windows ACL «как задача 161» | у Python fail-open (предупреждение и продолжение); при открытии ACL не проверяется; `-journal` наследует права |
| D11 | 4.8: «второй процесс не открывает тот же профиль (обе ОС)» | блокировку берёт окно (`ui_node_select.py`), не ядро; ключ — `node_id` из `myrtana.id` или хеш папки, не файл; на POSIX в Python межпроцессной блокировки нет; два ядра Python могут открыть один `keys.sqlite` |
| D12 | 4.8: POSIX `flock` в этапе 4 | постановка 203: `flock` — этап 7; расходится с `PORT-STEPS.md` 4.8 |
| D13 | Нумерация 4.1–4.10 | постановка 203 задаёт 4.1–4.7 с другим смыслом (например 4.6 = блокировка, в `PORT-STEPS.md` 4.6 = права); пункты 4.9 (`node_marker`, `node_list`) и 4.10 (`contacts_file`) в плане 203 отсутствуют |
| D14 | Не упомянуто | `meta.node_seed_blob` (семена узла, вне `meta_mac`); сборка мусора при открытии с `now_ms` (запись при открытии; статус: в Rust не реализована, остаётся для 4.4); `secure_delete`; неатомарный `create` (6.1); busy timeout 5 с |
| D15 | Критерий этапа: «повреждённая база даёт отказ без создания новой личности» | в `storage.py` `open` никогда не создаёт базу; `create` отказывает на существующем файле; в `core_entry` `create_node` — `STORE_EXISTS`. Поведение окна при отказе открытия в этой задаче не проверялось |
| D16 | После 209: строгая проверка DDL | Находка: лишние колонки и таблицы в защищённых таблицах не проверяются ни в Python (`storage.py:1671`, `:3467`, `:3812`), ни в Rust (`read.rs`, после 209); строгая проверка DDL удалена |
| D17 | После 209: паритет раскладки | Отказы при отсутствии обязательных таблиц и колонок — как в Python: `protocol table is missing`, `protocol table column is missing` (`storage.py:1668–1673`); аналогично для `pending_hard_reset`, `contacts`, `messages` — по соответствующим строкам `storage.py` |
| D18 | Постановка 209: событие `STORE_INTEGRITY_FAILED` | Решение принято: событие несёт только код и имя таблицы, без ключа строки и причины (`storage.py:623–626` запрещает Contact_ID, Key_ID и содержимое в записи). Это отступление от постановки 209, записано здесь |
| D19 | Открытие с ошибкой | События плохих строк `contacts` возвращаются вместе с ошибкой (`StoreError::WithEvents { source, events }`, `StoreError::events()`) только при отказе на шагах 13–14 (`messages`, раскладка `PROTOCOL_A_SCHEMA`), т. е. после проверки `contacts`. При отказе по state MAC `contacts` (шаг 12) и на более ранних шагах событий нет — паритет с `storage.py:3509–3522` (сначала state MAC, потом события по строкам). Без плохих строк ошибка не оборачивается |
| R12 (задача 212; прежний номер R3 раздела 9, task 213) | Поправка владельца к 212: группы Н1, Н2, Н3 (12.3.1) — каждая одной транзакцией `BEGIN IMMEDIATE`, полностью откатываемой | Н1–Н3 в Rust — одна транзакция на группу; в Python — отдельные транзакции (`core_entry.py:1648–1736`, `:1676–1682`, `:1586–1592`); расхождение, исправление Python — отдельное решение владельца. Rust (`crates\myrtana-store\src\write.rs`): Н1 — `take_pool_key_for_send` (ключ пула `USED` и запись `outbound_pending` `OPEN` вместе; ключ не становится `USED` без `outbound_pending`); Н2 — `deliver_queued_message` (удаление строки очереди и `DELIVERED` вместе); Н3 — `expire_due_queue_rows` (вся просрочка очереди контакта вместе) |
| R13 (задача 212в; прежний номер R4 раздела 9, task 213) | `time_floor.max_observed_ms`: запись нецелого значения | Rust: `StoreError::Sqlite` (отказ SQLite); Python: `TypeError` (по чтению кода, не запускалось). Оба отказывают и строку не пишут. Расхождение не выровнено; принято как есть |
| R14 (задача 212в; решение владельца; прежний номер R5 раздела 9, task 213) | Граница `check_ack_bundle` (`protocol_a.py:1583–1651`) | Проверка пакета и подписи Ed25519 — до транзакции, в протокольном слое вне `myrtana-store`. Хранилище даёт атомарную операцию «доставка» (`deliver_queued_message`, Н2) с уже проверенными полями. Сборка после пополнения пула остаётся отдельной транзакцией, как в Python (`protocol_a.py:1597–1599`) |
| R15 (задача 212в; прежний номер R6 раздела 9, task 213) | Отказ самого `ROLLBACK` | В Rust точки инъекции нет, тест не покрывает этот случай. Известный пробел. Косвенно проверено: исходная ошибка возвращается, `is_autocommit()` истинно (Q14) |
| R16 (задача 213) | `outbound_insert` (`storage.py:2989-2997`): автокоммит одного `INSERT` (`protocol_a.py:1559`) | Rust: публичный `outbound_insert` есть в двух видах — метод `WriteTx` (внутри транзакции, Н1) и функция `write::outbound_insert` (своя транзакция `BEGIN IMMEDIATE`). Строка `outbound_pending` та же; таблица без MAC, пересчёт состояния MAC не выполняется (1.3, 12.4). Различие только в обёртке транзакции, байты файла те же |
| R17 (задача 213) | `outbound_insert` с неизвестным `status` | Python: `sqlite3.IntegrityError` от `CHECK` таблицы (текст SQLite). Rust: `StoreError::InvalidInput("outbound status: expected OPEN, CLOSED or EXPIRED_ON_RECIPIENT")` до SQL; строка не пишется в обоих случаях. Текст Rust-only, в Python текста нет |
| R18 (задача 213) | `outbound_insert`: границы и текст отказов | Rust ограничивает `created_at` диапазоном `0..2^62` (граница `protocol_a._time`), Python на уровне `storage` принимает любое целое, которое пройдёт `CHECK` (`created_at_ms >= 0`). Повтор `msg_id` в Rust: `InvalidInput("msg_id is already in outbound_pending")` (текст `protocol_a.add_outbound`), в Python `sqlite3.IntegrityError`. Тексты `node_seeds` в Rust — дословные английские из формата 2 (`node seeds blob: invalid length`, `node seeds blob cannot be decrypted`; исправлено в задаче 217, раньше брались русские тексты старой копии `Myrtana`), тексты `outbound_insert` — английские из `protocol_a`. Решение сохраняется как документированное |
| R19 (задача 215) | Права файла при создании: Python `storage.py:627-690` — ACL через icacls, при отказе только предупреждение и продолжение; POSIX — без изменения прав | Rust: Windows — защищённый DACL только текущему пользователю через myrtana-memlock (SetNamedSecurityInfoW, read-back), POSIX — 0600; при отказе создание отказывает (fail closed), файл не остаётся. Решение владельца: отказ при неудаче (см. вопрос к владельцу в отчёте). Каталог не создаётся и не меняется |
| R20 (задача 219) | `new_node_id` (`node_marker.py`): `secrets.token_hex(16)` | Rust: крейт `myrtana-store` не содержит источника случайных чисел; вместо `new_node_id` — `node_id_from_bytes(&[u8; 16])`, 16 байт CSPRNG передаёт вызывающий. Результат тот же формат (32 строчных hex-цифры). `write_marker(node_id=None)` в Rust не существует: номер всегда передаётся |
| R21 (задача 219) | Одиночный суррогат в JSON списка узлов (`"\ud800"` в `nodes.json`) | Python `json.loads` принимает и даёт строку с одиночным суррогатом; Rust: файл считается повреждённым (`LIST_DAMAGED`), список пуст. Корректная пара суррогатов (`😀`) в обоих случаях даёт один символ (сверено с эталоном). Файл с таким содержимым в обычной работе не появляется (`save_nodes` не пишет суррогатов) |
| R22 (задача 219) | JSON глубже 512 уровней во вложенности | Проверено запуском Python (задача 220). Плоские 600 `[`: Python даёт `LIST_DAMAGED` (файл повреждён по структуре). `{"nodes":` и 600 вложенных `[`: Python даёт пустой список без события — запись невалидна и пропущена, файл не повреждён. Rust на этом входе даёт `LIST_DAMAGED`: разбор останавливается на глубине 512. `{"nodes":` и 100000 вложенных `[`: Python падает `RecursionError`, исключение выходит из `load_nodes` наружу (дефект Python; предел задаёт рекурсия интерпретатора, не 512). Rust не падает ни на каком входе. Расхождение в поведении на входах глубже 512 — решение владельца; Python не менялся |
| R23 (задача 219) | Папки-соединения (junction) Windows при поиске по маркеру | Python `entry.is_dir(follow_symlinks=False)` для junction может вернуть другой результат, чем `file_type().is_dir()` Rust; Rust junction и символьные ссылки не обходит. Вывод поиска может отличаться только для узла, лежащего за junction. Не проверено на живом томе |
| R24 (задача 219) | `os.path.abspath` | Rust: `std::path::absolute` и собственные функции пути в духе `ntpath` (Windows) / `posixpath`. На POSIX `..` не сворачивается (`std::path::absolute` этого не делает, `posixpath.abspath` делает), поэтому сравнение путей с `..` может отличаться. На Windows путь с `..` приводится как у Python (сверка не покрывает редкие формы `\?\`, UNC) |
| R25 (задача 219) | Логирование `_log` (`node_marker.py`, `node_list.py`) | Не перенесено: в Rust-крейте нет логгера, сообщения («node list is damaged», «invalid entries skipped: N», «search limit reached») не пишутся. Решения кода (повреждён, пропущен, лимит) те же; счётчик пропущенных записей наружу не отдаётся |
| R26 (задача 230, решение владельца) | Граница таймаута подтверждения `confirm_with_timeout` (`link.py:142`, `:159–183`) | Выбор, а не совпадение с Python: ответ считается вовремя при `elapsed < 60000` мс (строго), на границе 60000 мс — нет. В Python граница недетерминирована (поток). Rust (`pending.rs`): `confirm_with_timeout`, `TOFU_TIMEOUT_MS = 60000`. Решение владельца, 2026-12-04 |

Расхождения `key-domains.md` с кодом (для справки): номера строк сдвинуты (документ сам это отмечает); `alice_pool`
не упомянут среди пользователей обёртки предключей и AAD `_aad` (§2, §4).

---

## 10. Открытые вопросы (для владельца и Мильтена)

1. `alice_pool` и `prekeys` используют один ключ `wrapper(contact_id, key_id)` и один AAD; `nonce`/`ciphertext`
   обеих таблиц не под `row_mac`. Блоб из `prekeys` с той же парой `(contact_id, key_id)` расшифруется в строке
   `alice_pool` и наоборот. Переносить как есть (паритет) или фиксировать как находку для Python? (Проверка
   эксплуатируемости не делалась.)
2. `create` не атомарен (6.1). Rust повторяет поведение Python или создаёт схему и `meta` одной транзакцией? Байты
   готовой базы одинаковы; различается только состояние после сбоя.
3. ACL на Windows: fail-open (как Python) или отказ создания в Rust? Ограничивать ли папку и `-journal`?
4. POSIX: какие права (файл 0600, каталог 0700?) и когда (этап 4 или 7/9)? В Python паритета нет.
5. Блокировка: в связке «окно Python + ядро Rust» мьютекс берёт только окно (как сейчас), или ядро тоже? Нужна ли
   блокировка на уровне ядра (два ядра на один файл сейчас не исключены)?
6. Сравнение DDL для 4.1: побайтно по тексту `sqlite_master` или по структуре (`table_info`, индексы, `CHECK`)?
7. Генерация недостающих KAT (2.5): независимая сборка (как `test_storage_kat.py`) или вызов функций `storage.py`?
   Где хранить эталонные базы (`vectors\` или отдельно, с учётом размера)?
8. `journal_mode`, `busy_timeout`, `user_version`/`application_id`: фиксировать текущие значения Python как часть
   формата?
9. Пункты `PORT-STEPS.md` 4.9 и 4.10 — в этап 4 (как 4.8/4.9 нового плана) или переносятся?
10. Тексты docstring `storage.py` (`messages:`/`chat:` против `conversation:`; «BE8» в двух смыслах) — править в Python
    отдельной задачей или только отметить?

Вопросы задачи 211 (запись, раздел 12; предложения исполнителя — в 12.6, решение за владельцем):

11. Атомарное создание. Rust уже создаёт файл атомарно (шаг 4.1: временный файл и жёсткая ссылка,
    `crates\myrtana-store\src\lib.rs`, `create_schema`), Python — нет (6.1). Принять это как записанное расхождение R1
    (и тем самым закрыть вопрос 2) и в 4.4 дописывать все строки `meta` в ту же транзакцию временного файла? ACL
    (4.6) в этом случае ставится на временный файл до записи ключевого материала — подтвердить.
12. Режим «запись в чужой транзакции» (12.1, режим В): в Python обёртки таблиц с MAC пишут и пересчитывают MAC в
    транзакции, открытой на соединении не через `transaction()`, без своего `COMMIT`/`ROLLBACK`. В Rust не
    воспроизводить (вся запись только через объект транзакции, пересчёт перед `COMMIT`) — расхождение R2 только в API,
    байты файла те же. Согласны?
13. `_sweep_prekeys` проверяет MAC состояния `prekeys` без учёта флага «грязная» (`storage.py:4137` → `:1695`), в
    отличие от пула и эпох (`:2506-2507`, `:2193-2194`). Если в той же `transaction()` предключи уже менялись до
    `collect_all`, сборка, по чтению кода, откажет `RowMacError` и откатит транзакцию (запуском не проверено;
    достижимость по вызывающим не проверена). Rust: паритет (повторить отказ) или исправить по образцу пула и эпох
    (расхождение R6) и сообщить в Python?
14. Ошибка самого `ROLLBACK` (`storage.py:1860`, `:1777`, `:2004`, `:2217`, `:2647`, `:3239`, `:3595`, `:3850`) не
    перехвачена и, по чтению кода, заменяет исходное исключение (перехват есть только после неудачного `COMMIT`,
    `:1869-1873`). Rust возвращает исходную ошибку (расхождение R5 только в классе/тексте ошибки при двойном сбое) —
    согласны?
15. Горячий журнал и чтение: путь чтения Rust открывает файл `SQLITE_OPEN_READ_ONLY` (`read.rs:917`). Если после
    сбоя остался `keys.sqlite-journal`, такое соединение, вероятно, не сможет откатить журнал (не проверено). Что
    делает следующий запуск: сначала открывает на запись (откат), отказывает или читает? Нужен тест (12.7, T4).
16. Состав групповых транзакций у вызывающих (`protocol_a.py`, `epoch_send.py`, `protocol_b1b.py`,
    `protocol_bob_contact.py`, `core_entry.py`; 12.3) в задаче 211 не разбирался. Инвентаризация — часть 4.4 или
    этапа переноса этих модулей? От этого зависит набор эталонных баз «до/после группы» (12.7).
17. Критерий приёмки 4.4: логический дамп (`SELECT *` всех таблиц, как в разделе 8) или побайтное совпадение
    файлов? Побайтное зависит от версии SQLite и порядка страниц; предложение — логический дамп плюс SHA-256 только
    для баз Python. Фиксировать ли `PRAGMA synchronous` (Python не задаёт, умолчание SQLite) — дополнение к вопросу 8.
18. Задача 215: окно SQLite-журнала `<tmp>-journal` при создании: журнал создаётся SQLite с наследуемыми правами раньше, чем они
    ограничены у основного файла. Варианты: (а) `journal_mode=MEMORY/OFF` только на время `build_schema`; (б) заранее
    созданный журнал с ограниченными правами; (в) признать допустимым. Решение владельца.

---

## 11. Хеши прочитанных файлов

SHA-256, первые 16 hex. Хеши `.py` сверены с `docs\baseline\revision.md` (совпадают для `storage.py`,
`node_lock.py`, `node_layer.py`, `node_marker.py`, `core_entry.py`).

| Файл | Размер | SHA-256 (16) | Прочитано |
|---|---|---|---|
| `myrtana_pub\crypto\v2\storage.py` | 246157 | `b5dd3b9865a96a2a` | 1–1940, 2084–2190, 2243–2302, 2399–2420, 2530–2763, 3039–3345, 3440–3560, 3790–3854, 3975–4026, 4210–4252; остальное — поиском |
| `myrtana_pub\crypto\v2\test_storage_kat.py` | 19800 | `ab863a511f91dd2f` | полностью |
| `myrtana_pub\crypto\v2\test_storage.py` | 97343 | `12408290267e5cd0` | 172–180, 659–774, 1300–1334 |
| `myrtana_pub\crypto\v2\node_lock.py` | 6968 | `e1b865c7c86875a3` | полностью |
| `myrtana_pub\crypto\v2\node_layer.py` | 8286 | `193584711239bed6` | полностью |
| `myrtana_pub\crypto\v2\node_marker.py` | 12510 | `55027b410dc0adb7` | 20–219 |
| `myrtana_pub\crypto\v2\core_entry.py` | 127623 | `5d5eb93a33ffa4a8` | 985–1129 |
| `myrtana_pub\crypto\v2\ui_node_select.py` | 38721 | `5570c4a8d958416e` | 36–65, 455–504 |
| `myrtana_pub\docs\key-domains.md` | 18779 | `d7fb121d604cef59` | полностью (копия в `myrtana-rs\vectors\` — тот же хеш) |

Прочие прочитанные файлы (не Python): `Myrtana\PORT-STEPS.md` `789a98905dccb540`; `Myrtana\ZADACHA_GORNU.md`
`10a56fd5d67e80a7` (только задача 203, строки 5021–5036); `myrtana-rs\docs\deviations.md` `c88797447b6f66a1`;
`myrtana-rs\crates\myrtana-store\src\lib.rs` и `myrtana-lock\src\lib.rs` `4d518ee5f7ca769b` (одинаковые заглушки).

---

## 12. Запись (проект шага 4.4; задача 211)

Раздел добавлен после раздела 11, а не перед ним: так нумерация разделов 1–11 и ссылки на них не меняются. Это
проект: код Python и Rust не менялся. Решения владельца не принимались; где нужен выбор — ссылка на вопросы 11–17
раздела 10.

Источник — `storage.py` той же ревизии: хеш `b5dd3b9865a96a2a`, размер 246157 байт, 4251 строка (сверено заново в
211). Прочитано для раздела: 700–726, 1462–1901, 1956–2090, 2180–2534, 2606–2766, 2816–3115, 3200–3449,
3556–3655, 3750–3919, 3975–4234; кроме того, все `UPDATE meta`/`INSERT INTO meta` найдены поиском. Их ровно
восемь: два `INSERT` при создании (`:1539`, `:1553`) и шесть `UPDATE` MAC состояния (`:1747`, `:1969`, `:2182`,
`:2612`, `:3205`, `:3563`). `DELETE FROM meta`, смены пароля, `PRAGMA synchronous`, `PRAGMA journal_mode` в
`storage.py` нет. Вызывающие читались только поиском и фрагментом `core_entry.py:1575-1600`.
Rust: `crates\myrtana-store\src\lib.rs` (`2d67474538556266`, строки 225–399), `src\read.rs` (`ba35516cc5fcb66e`,
поиском), `src\mac.rs` (`6cc4aff24b3e6466`, список функций поиском).

Что уже есть в Rust: все `row_mac`, `state_mac` и `meta_mac` (`mac.rs`), проверка при открытии (`read.rs`, только
чтение, `SQLITE_OPEN_READ_ONLY`, `BEGIN DEFERRED`), создание схемы со строкой `format_version`
(`lib.rs`, `create_schema`). Записи строк данных и пересчёта MAC состояния нет.

### 12.1 Модель транзакций Python

Соединение работает в автокоммите (`isolation_level=None`, `:1503-1507`), поэтому каждая транзакция открывается явно
командой `BEGIN IMMEDIATE`. Есть четыре уровня.

**А. `transaction()` (`:1827-1882`)** — единственная транзакция верхнего уровня:

1. `BEGIN IMMEDIATE` (`:1837`), затем `_in_tx = True` и шесть флагов «таблица изменена» сбрасываются (`:1838-1844`).
   Если `BEGIN` не прошёл (например, `SQLITE_BUSY` после 5 с), исключение выходит до установки флагов.
2. Тело (`yield db`, `:1846`).
3. Пересчёт MAC состояния изменённых таблиц, всегда в этом порядке (`:1847-1858`): `prekeys` (`:1848`) →
   `alice_pool` (`:1850`) → `pending_hard_reset` (`:1852`) → `epoch_keys` (`:1854`) → `send_queue` (`:1856`) →
   `contacts` (`:1858`).
4. Исключение в теле или при пересчёте — `ROLLBACK` (`:1859-1861`); откатывается вся транзакция, включая уже
   выполненные `UPDATE meta` других таблиц.
5. `COMMIT` (`:1864`). Если `COMMIT` не прошёл (например, `SQLITE_BUSY`), выполняется `ROLLBACK`, если транзакция ещё
   открыта; ошибка самого `ROLLBACK` проглатывается, наружу уходит исходная (`:1863-1874`).
6. Флаги сбрасываются в любом случае (`:1875-1882`).

Вложенный вызов `transaction()` выполнит второй `BEGIN` внутри открытой транзакции, и SQLite вернёт ошибку (6.2).

**Б. Обёртки таблиц с MAC состояния**: `_prekeys_write` (`:1752-1781`), `_phr_write` (`:1977-2008`), `_alice_write`
(`:2192-2221`), `_epoch_write` (`:2622-2651`), `_sq_tx` (`:3216-3243`), `_ct_tx` (`:3573-3599`). Все шесть устроены
одинаково и работают в одном из трёх режимов:

| Режим | Условие | Проверка MAC состояния по файлу | Пересчёт и `UPDATE meta` | `COMMIT`/`ROLLBACK` |
|---|---|---|---|---|
| A (внутри `transaction()`) | `self._in_tx` | один раз, перед первой записью в таблицу; ставится флаг (например, `:1762-1766`) | один раз перед `COMMIT` (уровень А, шаг 3) | делает `transaction()` |
| Б (своя транзакция) | не `_in_tx` и `not db.in_transaction` | перед записью (`:1772`) | сразу после тела (`:1774`) | свой `BEGIN IMMEDIATE` (`:1770`), `COMMIT` (`:1781`), `ROLLBACK` при любом исключении (`:1777`) |
| В (чужая транзакция) | не `_in_tx`, но `db.in_transaction` (транзакция открыта на соединении не через `transaction()`) | перед каждой записью | сразу после каждой записи | **нет**: исключение уходит наружу без отката, откат и фиксация — забота владельца транзакции |

Номера строк в таблице даны для `_prekeys_write`; в остальных обёртках порядок тот же (например, `_sq_tx`: проверка
`:3226`/`:3234`, пересчёт `:3236`, `BEGIN` `:3232`, `ROLLBACK` `:3239`, `COMMIT` `:3243`).

**В. `_msg_tx` (`:3838-3854`)** — для `messages`: своя транзакция `BEGIN IMMEDIATE` или текущая. MAC состояния у
`messages` нет. Через `_msg_tx` идёт только `messages_set_status` (`:3892`). `messages_put` (`:3856-3881`)
транзакцию не открывает: вне транзакции это одиночный `INSERT` в автокоммите (`:3874-3881`, docstring `:3863-3864`).

**Г. Таблицы 5–12** (`:2820-3037`): методы транзакцию не открывают и работают в транзакции вызывающего или в
автокоммите (комментарий `:2816-2818`). `part_a_purge` по docstring вызывается внутри `transaction()` (`:3018`), но
не проверяет этого.

Требования к транзакции у отдельных методов различаются:

- Проверяют `db.in_transaction`, то есть принимают любую транзакцию на соединении, в том числе режим В:
  `alice_store_pool` (`:2261-2262`), `alice_deprecate_available` (`:2326-2327`), `alice_drop_expired_conflicts`
  (`:2359-2360`), `epoch_put` (`:2722-2723`), `mark_prekey_used` (`:4095-4096`).
- Проверяет `self._in_tx`, то есть принимает только `transaction()`: `alice_take_available_in_tx` (`:2465-2466`).
- Открывают свою `transaction()` и поэтому не вызываются внутри открытой: `alice_set_status` (`:2441`),
  `alice_take_available` (`:2457`), `collect_alice_pool` (`:2493`), `collect_prekeys` (`:4125`),
  `collect_epoch_keys` (`:4181`).
- `collect_all` (`:4209-4228`): внутри `transaction()` (`_in_tx`) выполняется в ней, иначе открывает свою
  (`:4225-4228`). В режиме В (соединение в транзакции не через `transaction()`) её `BEGIN` даст ошибку SQLite — вывод
  по коду, запуском не проверялся.

Ошибки раскладки SQLite в методах с `@_layout_guard` превращаются в `CorruptedStoreError("table layout does not match
the format")`; `IntegrityError` проходит без изменений (`:700-724`).

### 12.2 Операции записи

«Охранник» — дополнительное условие `WHERE`, при несовпадении которого `rowcount` ≠ 1. MAC состояния всегда
пересчитывается через обёртку таблицы (12.1 Б).

| Метод | Строки | Таблица и SQL | Охранник; что при `rowcount` ≠ 1 | Обёртка / транзакция |
|---|---|---|---|---|
| `create` | 1509-1565 | схема; `INSERT` 9 строк `meta` (+ `node_seed_blob`) | — | 6.1, не атомарно |
| `put_prekey` | 3974-4001 | `prekeys` `INSERT`, `ver` = 1 | `IntegrityError` → `KeyExistsError` (`:4000-4001`) | `_prekeys_write` |
| `set_status` | 4038-4064 | `prekeys` `UPDATE` через `_row_update` (`:1806-1825`) | `ver = old` → `RowMacError «prekey row not updated»` | `_prekeys_write` |
| `mark_prekey_used` | 4083-4103 | то же, с `used_at_ms` | то же | `_prekeys_write`; только в транзакции |
| `delete_prekey` | 4105-4115 | `prekeys` `DELETE` | нет охранника; `rowcount` ≠ 1 → `KeyNotFoundError` (не `RowMacError`) | `_prekeys_write` |
| `_sweep_prekeys` | 4128-4172 | `delete_prekey` по списку | как у `delete_prekey` | внутри `transaction()` |
| `alice_store_pool` | 2242-2299 | `alice_pool` `INSERT` × 100, `ver` = 1 | `IntegrityError` → `StorageError` (`:2293-2294`); проверки «не более 100 AVAILABLE» до и после (`:2271-2276`, `:2295-2299`) | `_alice_write`; только в транзакции |
| `alice_deprecate_available` | 2317-2339 | `alice_pool` `UPDATE` через `_alice_row_update` (`:2223-2240`) | `status = old AND ver = old` → `RowMacError «pool transition … failed»` | `_alice_write`; только в транзакции |
| `alice_drop_expired_conflicts` | 2341-2379 | `alice_pool` `DELETE … status IN (USED, DEPRECATED)` | → `RowMacError «pool row not deleted»` | `_alice_write`; только в транзакции |
| `alice_set_status` | 2420-2448 | `_alice_row_update` | как выше | своя `transaction()` |
| `alice_take_available(_in_tx)` | 2450-2482 | выбор AVAILABLE, `_alice_row_update` → USED | как выше | `transaction()` |
| `_sweep_alice_pool` | 2496-2522 | `alice_pool` `DELETE` | → `RowMacError «pool row not deleted»` | `_alice_write` |
| `epoch_put` | 2711-2760 | `epoch_keys` `INSERT` (`ver` = 1) или `UPDATE`; `created_at_ms` не меняется | `ver = old` → `RowMacError «epoch row not updated»` | `_epoch_write`; только в транзакции |
| `_sweep_epoch_keys` | 4184-4207 | `epoch_keys` `DELETE` | → `RowMacError «epoch row not deleted»` | `_epoch_write` |
| `pending_hard_reset_put` | 2029-2067 | `INSERT` (`ver` = 1) или `UPDATE` | `ver = old` → `RowMacError «pending_hard_reset row not updated»` | `_phr_write` |
| `pending_hard_reset_delete` | 2069-2083 | `DELETE` по `ik_a` (и `nonce_a`) | нет охранника; возвращает `rowcount` | `_phr_write` |
| `send_queue_insert` | 3289-3315 | `send_queue` `INSERT`, `ver` = 1 | `IntegrityError` → `KeyExistsError` | `_sq_tx` |
| `send_queue_expire` | 3372-3394 | `UPDATE` → EXPIRED, `payload = NULL` | `status AND ver` → `RowMacError «send queue row not updated»` | `_sq_tx` |
| `send_queue_delete` | 3396-3407 | `DELETE` | нет охранника; возвращает `rowcount == 1` | `_sq_tx` |
| `send_queue_delete_expired` | 3409-3424 | `DELETE … status AND ver` | сумма ≠ числу строк → `RowMacError «send queue rows not deleted»` | `_sq_tx` |
| `address_book_add` | 3617-3650 | `contacts` `INSERT`, `ver` = 1 | `IntegrityError` → `KeyExistsError` (два текста) | `_ct_tx` |
| `address_book_rename` | 3751-3771 | `UPDATE display_name` | `ver = old` → `RowMacError «address book row not updated»` | `_ct_tx` |
| `address_book_remove` | 3773-3788 | `DELETE … ver` | → `RowMacError «address book row not deleted»` | `_ct_tx` |
| `messages_put` | 3856-3881 | `messages` `INSERT` | `IntegrityError` → `KeyExistsError` | нет (автокоммит или текущая) |
| `messages_set_status` | 3883-3914 | `UPDATE status, row_mac` | `row_mac = old_mac` (не `ver`) → `RowMacError «conversation row not updated»` | `_msg_tx` |
| `floor_advance` | 2820-2833 | `time_floor`: `INSERT OR IGNORE`, затем `UPDATE … max()` — **две команды** | — | нет |
| `msg_id_insert`, `msg_id_purge_expired` | 2835-2868 | `msg_id_cache` `INSERT OR REPLACE` / `DELETE` | — | нет |
| `err_throttle_put`, `bob_cooldown_put`, `nonce_cache_insert`, `rejected_put` | 2896-2940 | `INSERT OR REPLACE` / `OR IGNORE` / `ON CONFLICT` | — | нет |
| `pending_*`, `outbound_*` | 2960-3011 | `pending_requests`, `outbound_pending` | — | нет |
| `part_a_purge` | 3013-3037 | четыре `DELETE` | — | нет (по docstring — внутри `transaction()`) |

Во всех таблицах с `row_mac` новый `row_mac` и `ver + 1` пишутся **в той же команде**, что и данные строки.
`row_mac` вычисляется в памяти до команды; перед `UPDATE`/`DELETE` предыдущая строка проверяется по `row_mac`
(`_row_checked`, `_alice_row_checked`, `_epoch_row`, `_sq_row_checked`, `_ct_row_checked`). Исключение —
`delete_prekey` и `pending_hard_reset_delete`: там проверяется только MAC состояния таблицы.

### 12.3 Группы, которые меняются вместе

По `storage.py`:

| Группа | Где | Одна транзакция |
|---|---|---|
| Сборка мусора: `prekeys` → `epoch_keys` → `alice_pool` | `collect_all` (`:4209-4228`), при `open(now_ms)` (`:1650-1656`) | да; сбой любого шага откатывает весь проход (`:4212`) |
| Приём пакета: `alice_drop_expired_conflicts` → `alice_deprecate_available` → `alice_store_pool` и сжигание `nonce_A` | docstring `:2247-2249`, `:2352-2353` | да (транзакция вызывающего) |
| Отправка в новой эпохе: `alice_take_available_in_tx` и запись эпохи отправителя | docstring `:2462-2464` | да |
| Приём `msg_index = 1`: `mark_prekey_used` и `epoch_put` | docstring `:4085-4087` | да |
| `messages_put` при приёме или постановке в очередь | docstring `:3863-3864` | да, если вызван внутри `transaction()` |

У вызывающих (найдено поиском; состав транзакций не разбирался, вопрос 16):

- `core_entry.py:1585-1589` — `send_queue_insert` (через `outbox` `enqueue`) и `messages_put` OUT/SENT в одной
  `transaction()`: сбой любой из двух записей откатывает обе. Порядок пересчёта перед `COMMIT` — только
  `send_queue_state_mac` (у `messages` MAC состояния нет).
- `core_entry.py:1592-1597` (docstring) — удаление строки очереди и `messages_set_status` DELIVERED — **разные**
  транзакции: при сбое между ними строки очереди уже нет, а сообщение остаётся `SENT`. Так задумано.
- `transaction()` открывают также `protocol_a.py:1309`, `:1633`, `:1731`; `epoch_send.py:115`;
  `protocol_b1b.py:217`; `protocol_bob_contact.py:181`.

#### 12.3.1 Вызывающие: инвентаризация (задача 211б)

Только чтение кода, ничего не запускалось. Прочитано: `protocol_a.py` (`4e52596a66e97b94`) 365–500, 700–1909;
`protocol_b1b.py` (`c8699a962db22f5a`) 1–259; `protocol_bob_contact.py` (`71fe32aebcd6e48b`) 1–214;
`epoch_send.py` (`f022eb1b632d5f06`) 1–149; `outbox.py` (`0b911a568bfc8f1b`) 255–340; `contacts_file.py`
(`d751ad31e737ce2d`) 300–353; `core_entry.py` (`5d5eb93a33ffa4a8`, хеш тот же, что в разделе 11) 530–563,
595–649, 1095–1134, 1540–1909, 2025–2120; `link.py` (`4855dd061612f07f`) 386–539; `node_layer.py` 55–94.
Остальные модули `crypto\v2\*.py` — поиском по именам методов записи (12.2), `transaction`, `protocol_a_db`,
`execute`: записи в базу нет (`card.py` только читает, `address_book_get_by_onion`). Тесты `test_*.py`,
`nettest_*.py` пропущены.

Поиск шёл по имени метода, а не по `имя(`: `protocol_a.py` вызывает таблицы 5–12 через
`_store_sql(self._store.<метод>, …)` (`:455-473`), `messages_put` и `messages_set_status` берутся через `getattr`
(`protocol_a.py:376`, `core_entry.py:1599`). Прямого SQL через `protocol_a_db()` у вызывающих нет: он используется
только для проверки `in_transaction` (`protocol_a.py:382-383`); `contacts_file.py:316`, `:333` — только `SELECT`.

**Мест записи — 48.** `protocol_a.py` — 32: `floor_advance` `:752`; `err_throttle_put` `:816`; `bob_cooldown_put`
`:875`; `pending_hard_reset_delete` `:895`, `:901`, `:1000`, `:1009`, `:1496`, `:1903`; `pending_hard_reset_put`
`:958`, `:1444`; `nonce_cache_insert` `:1080`; `rejected_put` `:1130`; `msg_id_insert` `:1184`;
`pending_delete_peer` `:1219`; `pending_insert` `:1220`; `pending_delete_nonce` `:1232`; `collect_all` `:1312`,
`:1341`; `alice_drop_expired_conflicts` `:1314`, `:1640`; `alice_deprecate_available` `:1316`, `:1642`;
`alice_store_pool` `:1317`, `:1643`; `outbound_insert` `:1559`; `outbound_close_if_open` `:1571`; `mark_prekey_used`
`:1829`; `epoch_put` `:1832`; `messages_put` `:380`; `part_a_purge` `:1894`; `msg_id_purge_expired` `:1897`.
`protocol_b1b.py` — 3: `put_prekey` `:245`, `set_status` `:248`, `alice_deprecate_available` `:255`.
`protocol_bob_contact.py` — 1: `put_prekey` `:197`. `epoch_send.py` — 1: `alice_take_available_in_tx` `:117`.
`outbox.py` — 4: `send_queue_insert` `:275`, `send_queue_expire` `:284`, `send_queue_delete` `:325`,
`send_queue_delete_expired` `:335`. `core_entry.py` — 6: `address_book_add` `:558`, `KeyStore.create` `:1113`,
`messages_put` `:1588`, `messages_set_status` `:1603`, `send_queue_delete` `:1626`, `:1681`. `contacts_file.py` — 1:
`address_book_add` `:337`. `link.py`, `card.py`, `node_layer.py` — 0 (`node_layer.py:70` открывает `KeyStore.open`
**без** `now_ms`, поэтому сборка при открытии (`storage.py:1650-1656`) в рабочем пути не запускается).

Режим В (12.1) у вызывающих не найден: все групповые транзакции — `store.transaction()` (режим А), одиночные
вызовы вне её — режим Б или автокоммит.

**Группы в одной `transaction()`** (атомарны; при исключении откатывается всё перечисленное). «Вне» — что
выполняется до или после транзакции отдельно (см. таблицу неатомарных ниже).

| № | Группа (методы в порядке вызова; [ ] — по условию) | Где | MAC состояния перед `COMMIT` | Внешние действия |
|---|---|---|---|---|
| Г1 | выдача RES_BUNDLE: `floor_advance` → `nonce_cache_insert` → `bob_cooldown_put` → [`pending_hard_reset_delete` (+ `nonce_cache_insert` старого `nonce_A`)] → `put_prekey` × 100 → `set_status` DEPRECATED × k → [`alice_deprecate_available`, только подтверждённый Hard Reset] | `protocol_b1b.py:217-255`, `protocol_a.py:867-876`, `:892-902` | `prekeys`; [`alice_pool`]; [`pending_hard_reset`] | подпись Ed25519 внутри транзакции (`:241`, локально); отправка RES_BUNDLE — после `COMMIT` (ответ слушателю, `core_entry.py:620-635`) |
| Г2 | ожидание Hard Reset: `floor_advance` → [`nonce_cache_insert` старого] → `pending_hard_reset_put` | `protocol_a.py:944-959` | `pending_hard_reset` | нет |
| Г3 | `_err_allowed`: `err_throttle_put` | `protocol_a.py:812-816` | — | ERR_* отправляется после `COMMIT` |
| Г4 | запрос пула: `pending_delete_peer` → `pending_insert` | `protocol_a.py:1217-1221` (из `protocol_b1b.py:185`, `core_entry.py:1857`) | — | REQ_BUNDLE по сети после `COMMIT` (`core_entry.py:1891`) |
| Г5 | приём RES_BUNDLE (уточнение строки «Приём пакета» выше): `pending_delete_nonce` → `collect_all` (`prekeys`, `epoch_keys`, `alice_pool`) → `alice_drop_expired_conflicts` → `alice_deprecate_available` → `alice_store_pool` | `protocol_a.py:1309-1317` | `prekeys`, `alice_pool`, `epoch_keys` (если сборка что-то удалила) | нет |
| Г6 | приём ACK_BUNDLE: `outbound_close_if_open` → [`pending_delete_nonce` → `alice_drop_expired_conflicts` → `alice_deprecate_available` → `alice_store_pool`] | `protocol_a.py:1633-1643` | [`alice_pool`] | нет |
| Г7 | RES_CONTACT от известного IK: `pending_delete_nonce` → [`nonce_cache_insert`] → `pending_hard_reset_put` | `protocol_a.py:1438-1445` | `pending_hard_reset` | нет |
| Г8 | приём конверта (дополняет строку «`mark_prekey_used` и `epoch_put`»): [`floor_advance` своего IK, `:1746`] → `msg_id_insert` (`:1819`→`:1184`) → [`mark_prekey_used`] → `epoch_put` → `messages_put` IN | `protocol_a.py:1731-1836` | [`prekeys`], `epoch_keys` | подпись ACK внутри транзакции (`:1836`, локально); ACK отправляется после `COMMIT` |
| Г9 | новая эпоха отправителя: `alice_take_available_in_tx` | `epoch_send.py:115-135` | `alice_pool` | подпись внутри транзакции (`:134`); состояние эпохи — **только в памяти** после `COMMIT` (`:4`, `:136-137`): `epoch_put` на стороне отправителя нет (уточнение строки «Отправка в новой эпохе» выше) |
| Г10 | постановка в очередь: `send_queue_insert` → `messages_put` OUT/SENT | `core_entry.py:1586-1589` (уже выше) | `send_queue` | нет |
| Г11 | импорт контактов: `address_book_add` × N в пустую книгу | `contacts_file.py:332-337` | `contacts` | нет |
| Г12 | выдача RES_CONTACT: `put_prekey` × 100 | `protocol_bob_contact.py:181-210` | `prekeys` | подпись внутри транзакции (`:208`) |
| Г13 | отказ в Hard Reset: `pending_hard_reset_delete` → `nonce_cache_insert` | `protocol_a.py:996-1001` | `pending_hard_reset` | нет |
| Г14 | подтверждение RES_CONTACT (`ProtocolA.confirm_res_contact`): `floor_advance` → `pending_hard_reset_delete` | `protocol_a.py:1477-1497` | `pending_hard_reset` | нет |
| Г15 | очистка части A: `part_a_purge` → `msg_id_purge_expired` → `pending_hard_reset_delete` × n | `protocol_a.py:1893-1904` | [`pending_hard_reset`] | нет |
| Г16 | `msg_id_record`: `msg_id_insert` | `protocol_a.py:1171-1172` | — | нет |

Вызовов Г12–Г16, а также `ProtocolA.purge`, `reject_contact`, `BobIssuer.confirm_hard_reset`,
`issue_res_contact`, `SendQueue.on_keys_received` и `restart_with_new_nonce` в рабочих модулях (не тестах) поиском
не найдено; состав записан по коду функций.

Особенности внутри атомарных групп:

- `return` внутри `with store.transaction()` фиксирует уже сделанное, а не откатывает его. Так фиксируются:
  `floor_advance` в Г1 и Г2 при отказе `bob_reserve`/`_bob_check` (`protocol_b1b.py:220-224`,
  `protocol_a.py:947-956`); `floor_advance` своего IK в Г8 при `BAD_MAC` (`:1746` → `:1793`, `:1813`);
  `pending_hard_reset_delete` в Г1 при `NONCE_REPLAY` подтверждённого Hard Reset (`protocol_b1b.py:221-224`).
- Г8: ошибка `messages_put` внутри транзакции перехватывается (`protocol_a.py:379-385`), если транзакция ещё
  открыта: эпоха и `msg_id` фиксируются без строки чата. Это частичный результат по замыслу.
- Г5: единственный вызов `collect_all` внутри чужой транзакции. До него в ней пишется только `pending_requests`
  (без MAC), поэтому сценарий вопроса 13 (предключи изменены до сборки) из найденных вызывающих не достигается.

**Неатомарные последовательности** (одна прикладная операция — несколько транзакций или команд в автокоммите).
Это вход для решения о паритете.

| № | Последовательность | Где | Как сейчас | Что останется после сбоя между шагами |
|---|---|---|---|---|
| Н1 | отправка: `epochs.send` (Г9) → `add_outbound` (`outbound_insert`) → отправка по сети | `core_entry.py:1648`, `:1654`, `:1736` | Г9 — транзакция; `outbound_insert` — автокоммит (`protocol_a.py:1559`) | ключ пула `USED` зафиксирован, строки `outbound_pending` нет; конверт и эпоха были только в памяти (`out.envelopes`, `EpochSender._state`) и пропали. После перезапуска строка очереди остаётся `WAITING_KEYS`, следующая попытка берёт новый ключ пула: один ключ израсходован без отправки. MAC согласованы |
| Н2 | доставка: `check_ack_bundle` (`floor_advance` автокоммит `:1618` → Г6 → `collect_all` своей транзакцией `:1650`) → `send_queue_delete` (своя транзакция) → `messages_set_status` DELIVERED (`_msg_tx`) | `core_entry.py:1676-1682`; то же без ACK — `:1624-1627` | 3–4 отдельные транзакции | после Г6 до удаления строки: `outbound` `CLOSED`, строка очереди есть — следующий проход удаляет её и ставит DELIVERED (`core_entry.py:1624-1629`), то есть самовосстановление. После удаления строки до DELIVERED: сообщение навсегда `SENT` (пути исправления не найдено; так задумано, 12.3 выше). До `collect_all`: просроченные строки остаются до следующей сборки (см. Н6) |
| Н3 | постановка в очередь (Г10) → `_blocked_code` → `terminal` → `send_queue_expire` по строкам | `core_entry.py:1586-1592`, `outbox.py:278-286` | Г10 — транзакция; каждый `send_queue_expire` — своя транзакция (режим Б) | часть просроченных строк `EXPIRED`, часть `WAITING_KEYS`; следующий вызов `terminal()` доводит до конца (идемпотентно) |
| Н4 | приём конверта: `floor_advance` (`protocol_a.py:1677`, автокоммит) → [`_err_allowed`, Г3, `:1681`] → Г8 → [`_err_allowed`, Г3, `:1851`] | `protocol_a.py:1677-1853` | пол — две команды в автокоммите; Г8 и Г3 — отдельные транзакции | при сбое Г8 пол уже поднят (по замыслу: после подписи). Между Г8 (`key_lost`) и Г3: отметки ограничения ERR нет, ответ не отправлен |
| Н5 | приём RES_BUNDLE: `floor_advance` своего IK (`:1265` → `:718`) → `floor_advance` IK_B (`:1274`) → Г5 | `protocol_a.py:1302-1317` | 2 × автокоммит, затем транзакция | при сбое Г5 пол поднят, запрос открыт, пул не записан |
| Н6 | ACK с пополнением пула: Г6 → `_collect_after_accept` | `protocol_a.py:1649-1650` → `:1341` | две транзакции (задумано, docstring `:1597-1599`) | пул записан, просроченные строки остаются до следующей сборки; при открытии без `now_ms` (`node_layer.py:70`) следующая сборка — только при приёме RES_BUNDLE или следующем пополнении через ACK |
| Н7 | запрос пула: `floor_advance` своего IK (`protocol_a.py:1214`, автокоммит) → Г4 → подпись → при сбое подписи `cancel_request` (автокоммит, `protocol_b1b.py:191-193`) | `protocol_b1b.py:185-193` | автокоммит + транзакция + компенсирующий автокоммит | после Г4 до отмены: открытый запрос без отправленного пакета; живёт до TTL. `purge` в рабочих модулях не вызывается, поэтому строка остаётся до замены следующим `open_request` к тому же контакту (`pending_delete_peer`) |
| Н8 | REQ_BUNDLE: `check_req_bundle` (`floor_advance` `:797` → [Г3 `:799`]) → Г1 или Г2 | `protocol_b1b.py:113-119` | автокоммит, затем 1–2 транзакции | пол поднят; повторная проверка в `bob_reserve` закрывает гонку |
| Н9 | RES_CONTACT: `floor_advance` своего IK (`:1385`) → `floor_advance` IK_B (`:1394`) → [Г7] или [TOFU → `cancel_request` `:1409`, автокоммит]; отказ в TOFU — `cancel_request` (`link.py:408`) | `protocol_a.py:1384-1411` | автокоммиты; обратный вызов TOFU — между чтением и `cancel_request`, транзакция в это время не открыта | пол поднят, запрос открыт. Записи пула для принятого RES_CONTACT в рабочих модулях не найдено (`alice_store_pool` вызывается только в Г5, Г6) |
| Н10 | ошибки 0x10–0x14: `floor_advance` (`:1542`) → `cancel_request` (`:1548`) или `outbound_close_if_open` (`:1550`) | `protocol_a.py:1542-1551` | автокоммиты | пол поднят, запрос или запись `outbound` не закрыты |
| Н11 | «Принять» Hard Reset: `hard_reset_prepare` (`pending_hard_reset_delete` режим Б `:1009`, `floor_advance` `:1062`, Г3 `:1068`) → Г1 | `protocol_b1b.py:154-158`, `protocol_a.py:1044-1070` | до 3 транзакций/автокоммитов, затем Г1 | строка ожидания удалена без отметки ограничения ERR (истёкший запрос); или пол поднят без выдачи. В рабочих модулях не вызывается |
| Н12 | `floor_advance` вне транзакции | `storage.py:2828-2833` | две команды (уже в 12.5) | строка `max_observed_ms = 0` = отсутствие строки |
| Н13 | `on_keys_received`: отправка `send(msg_id, payload)` → `send_queue_delete` | `outbox.py:324-325` | сеть **до** записи в базу | сообщение отправлено, строка очереди осталась: повторная отправка. В рабочих модулях не вызывается (`core_entry.py:1889`) |
| Н14 | `msg_id_record`, `reject_contact`: `floor_advance` (автокоммит) → Г16 / `rejected_put` (автокоммит) | `protocol_a.py:1170-1172`, `:1129-1130` | отдельные | пол поднят без записи. В рабочих модулях не вызывается |
| Н15 | создание узла: `KeyStore.create` → `close` → `_open_node`; при сбое — `_remove_created_files` | `core_entry.py:1112-1133` | 6.1 | 6.1; при сбое открытия файлы удаляются вызывающим |

Не разобрано полностью:

- Отправка ответов слушателем (ACK, RES_BUNDLE, ERR_*): байты собираются в `core_entry.py:620-635` после
  `COMMIT`, но код, который пишет их в сокет (слушатель), в 211б не читался. Что база переживает неотправленный
  ответ — вывод по порядку вызовов, а не по коду слушателя.
- Обратный вызов подписи `sign` в Г9 (`core_entry.py:1543-1545`) читает `store.node_seeds()` на том же соединении
  внутри транзакции. Записи там нет (`storage.py:3082-3089`, прочитано начало), но функция дочитана не до конца.
- `PendingContacts.admit` (`link.py:535`) и счётчики `RetryCounters` — по чтению, состояние в памяти; классы не
  дочитывались.

### 12.4 Пересчёт MAC после записи

| Строка `meta` | Функция записи | `UPDATE meta` | Откуда значение | Нет строки `meta` | Место в порядке перед `COMMIT` |
|---|---|---|---|---|---|
| `prekeys_state_mac` | `_write_state` (`:1745-1750`) | `:1747` | `_current_state_mac` (`:1717-1728`): `row_mac` из файла, `ORDER BY contact_id, key_id` | `RowMacError «state MAC of the prekey table is missing»` (`:1750`) | 1 (`:1848`) |
| `alice_pool_state_mac` | `_alice_write_state` (`:2179-2185`) | `:2182` | `_alice_current_state_mac` | `… Alice's pool table is missing` (`:2185`) | 2 (`:1850`) |
| `state_mac.pending_hard_reset` | `_phr_write_state` (`:1961-1972`) | `:1969` | `_phr_raw_rows`, ключ INTEGRITY | `… pending_hard_reset table is missing` (`:1972`) | 3 (`:1852`) |
| `epoch_keys_state_mac` | `_epoch_write_state` (`:2609-2615`) | `:2612` | `_epoch_current_state_mac` | `… epoch table is missing` (`:2615`) | 4 (`:1854`) |
| `send_queue_state_mac` | `_sq_write_state` (`:3200-3209`) | `:3205` | `_sq_current_state_mac` | `… send queue is missing` (`:3208`) | 5 (`:1856`) |
| `contacts_state_mac` | `_ct_write_state` (`:3558-3566`) | `:3563` | `_ct_current_state_mac` | `… address book is missing` (`:3566`) | 6 (`:1858`) |
| `meta_mac` | — | никогда после создания | зависит только от `format_version` и `kek_salt` (`:948-954`), которые не меняются; пишется один раз (`:1542`) | — | — |
| `node_seed_blob` | — | никогда после создания (`:1550-1555`) | — | — | — |

Правила:

1. MAC состояния пересчитывается по `row_mac`, прочитанным **из файла** в той же транзакции, а не из памяти. Поэтому
   значение зависит только от итогового набора строк. Число пересчётов (после каждой записи в режимах Б и В или один
   раз в режиме А) и их порядок на байты файла не влияют.
2. Перед первой записью MAC состояния сверяется с файлом. Иначе пересчёт узаконил бы строку, откаченную при открытом
   хранилище (docstring `:1756-1757`).
3. `messages`: MAC состояния нет; `row_mac` строки пишется в том же `UPDATE` (`:3907-3911`). Таблицы 5–12 MAC не
   имеют.
4. Если пересчёт не завершился (`RowMacError «… is missing»`; `ValueError` формы `row_mac`, превращённый в
   `RowMacError «row_mac: invalid form»` (`:1727-1728`, `:1967-1968`); `CorruptedStoreError` через `_layout_guard`;
   ошибка SQLite), то в режимах А и Б выполняется `ROLLBACK` всей транзакции (`:1859-1861` или `:1775-1778` и
   аналоги). Полузаписанного MAC в файле не остаётся: атомарность обеспечивает транзакция SQLite. В режиме В
   исключение уходит владельцу транзакции. Если тот поймает его и выполнит `COMMIT`, в файле окажутся изменённые
   строки со старым MAC, и следующий `open` откажет `RowMacError «state MAC of … does not match»`.

Замечание по коду (вывод по чтению, запуском не проверено). `_sweep_prekeys` вызывает `_verify_rows` (`:4137`), а тот
безусловно вызывает `_verify_state` (`:1695`). Пул и эпохи передают `check_state=not …_state_pending()`
(`:2506-2507`, `:2193-2194`). Если внутри одной `transaction()` предключи уже изменены до `collect_all`, MAC в `meta`
устарел до пересчёта, и сборка откажет `RowMacError` с откатом. Вопрос 13.

### 12.5 Сбой посередине

Атомарность и долговечность обеспечивает SQLite: журнал отката `keys.sqlite-journal` (`journal_mode = delete`, 1.1).
`PRAGMA synchronous` Python не задаёт, действует умолчание сборки SQLite (по документации SQLite — `FULL`; в этой
задаче не проверялось).

| Что случилось | Состояние файла | Что видит следующий запуск |
|---|---|---|
| Разрыв питания или смерть процесса до `COMMIT` (уровни А, Б, `_msg_tx`) | файл и горячий журнал | при первом обращении на запись SQLite откатывает журнал и восстанавливает состояние до транзакции; `open` проходит. Открытие только для чтения (Rust `read.rs:917`) и горячий журнал — не проверено, вопрос 15 |
| То же после `COMMIT` (журнал удалён) | новое состояние | `open` проходит |
| Ошибка записи (`SQLITE_FULL`, `SQLITE_IOERR`) на команде | исключение → `ROLLBACK` | состояние до транзакции. При некоторых ошибках SQLite сам откатывает транзакцию, и явный `ROLLBACK` (`:1860` и обёртки) может упасть с «no transaction is active», заменив исходную ошибку (вывод по коду, вопрос 14) |
| `SQLITE_BUSY` на `BEGIN IMMEDIATE` (другой писатель дольше 5 с) | без изменений | исключение до записи (`:1837`; в обёртках `:1770` и аналоги) |
| `SQLITE_BUSY` на `COMMIT` (чужой читатель держит `SHARED`) | `ROLLBACK` (`:1863-1874`) | состояние до транзакции |
| Сбой между двумя отдельными транзакциями одной прикладной операции (например, удаление строки очереди и DELIVERED, 12.3) | первая транзакция зафиксирована | `open` проходит, MAC согласованы; прикладное состояние промежуточное (так задумано) |
| `messages_put` или таблицы 5–12 в автокоммите | каждая команда атомарна сама по себе | `floor_advance` вне транзакции — две команды: после сбоя между ними остаётся строка `max_observed_ms = 0`, что равно отсутствию строки (`time_floor_get` → 0, `:2887`) |
| Python `create`: сбой между `executescript` и `INSERT meta` (6.1) | схема без `meta` | `metadata: invalid form` / `metadata cannot be read`; повторный `create` — `storage file already exists` |
| Rust `create_schema` (4.1): сбой до жёсткой ссылки | `path` нет; может остаться `<имя>.tmp-<hex>` | `storage file not found`; `create` проходит |
| Исключение в режиме В, а владелец транзакции всё равно сделал `COMMIT` | строки изменены, MAC старый | `RowMacError «state MAC … does not match»` при `open` |

Параллельное открытие. В Python блокировки ядра нет (5.1). Два процесса с одним файлом сериализуются только
блокировками SQLite: `BEGIN IMMEDIATE` берёт `RESERVED`, второй писатель ждёт до 5 с. Каждая запись сверяет MAC
состояния с файлом (12.4, правило 2), а строк `KeyStore` в памяти не держит (кроме `_seeds`). Поэтому чужая
легитимная запись с тем же KEK не ломает целостность, а запись без KEK обнаруживается. Исключение — откат таблицы
вместе со строкой `meta` (6.3). Взаимное исключение процессов — шаг 4.8 (мьютекс узла, 5.2) и вопрос 5; в 4.4 оно не
реализуется, но тесты T7 (12.7) проверяют поведение и без него.

### 12.6 Отличия Rust от Python: предложения

Ниже предложения исполнителя. Решает владелец; номера вопросов — раздел 10.

| № | Где Python | Предложение для Rust | Паритет файла | Вопрос |
|---|---|---|---|---|
| R1 | `create` не атомарен (6.1, `:1534-1537`) | атомарно, как уже сделано в 4.1 (временный файл и жёсткая ссылка): все строки `meta` (`kek_salt`, `meta_mac`, 6 MAC состояния, `node_seed_blob`) пишутся в той же транзакции временного файла (`lib.rs`, `build_schema`). ACL — на временный файл до ключевого материала, как Python делает до схемы (`:1533`) | да: готовая база та же; различается только состояние после сбоя | 2, 11 |
| R2 | режим В: запись в чужой транзакции, пересчёт после каждой операции, без своего отката | вся запись — только через объект транзакции (аналог `transaction()`), флаги «изменена» и пересчёт перед `COMMIT` в порядке `:1847-1858`; режимы Б и В не воспроизводятся | да (правило 1 в 12.4) | 12 |
| R3 | `messages_put` вне транзакции — автокоммит | паритет: одиночный `INSERT` атомарен | да | — |
| R4 | `floor_advance` — две команды (`:2828-2833`) | паритет по результату; допустим один `INSERT … ON CONFLICT DO UPDATE SET max_observed_ms = max(…)` | да | — |
| R5 | ошибка `ROLLBACK` заменяет исходную (`:1860`, обёртки) | возвращать исходную ошибку (откат при сбросе транзакции, ошибка отката не всплывает) | да; различие только в ошибке при двойном сбое | 14 |
| R6 | `_sweep_prekeys` проверяет MAC состояния и в «грязной» транзакции (`:4137`) | паритет или исправление по образцу пула и эпох | да (меняется только отказ/не отказ) | 13 |
| R7 | различия охранников и классов ошибок: `delete_prekey` → `KeyNotFoundError`; `send_queue_delete` и `pending_hard_reset_delete` без охранника; `messages` — охранник `row_mac`, не `ver` | паритет: те же классы и тексты (3.3) | да | — |
| R8 | `db.in_transaction` и `self._in_tx` в разных методах (12.1) | при R2 обе проверки совпадают; тексты `… is written only inside transaction()` сохранить | да | 12 |
| R9 | `part_a_purge` не проверяет, что транзакция открыта | требовать транзакцию на уровне типов | да | — |
| R10 | `BEGIN IMMEDIATE`, busy timeout 5 с, `secure_delete = ON` на соединении записи (`:1506`) | паритет (5.2, 7.1) | да | 8 |
| R11 | nonce и соль из `os.urandom` | паритет; в тестах — внедряемый источник (как подмена `os.urandom` в эталонах 4.3) | да | — |

Находка Q13 для Python (задача 212в, исправление по вердикту Мильтена; решение владельца по вопросу 13 — задача 211,
«да» на рекомендацию: «в Rust — правильно: MAC с учётом изменений в транзакции; находку для Python записать в
документ»). Статус R6 / вопроса 13: решено владельцем (задача 211); в Rust учтено.

- Python (`crypto\v2\storage.py`, вывод по чтению кода, запуском не проверено): `collect_prekeys` (`:4117-4126`) и
  `_sweep_prekeys` (`:4128-4172`) вызывают `_verify_rows` (`:4137`), а тот проверяет MAC состояния `prekeys`
  всегда, без учёта флага `_state_dirty`. `transaction()` (`:1827-1882`) пересчитывает MAC состояния только перед
  `COMMIT` (`:1847-1858`). Поэтому если внутри одной `transaction()` предключи уже изменены (`put_prekey`,
  `set_prekey_status`, `mark_prekey_used`, `delete_prekey`), а затем вызвана сборка (`collect_all` или
  `_sweep_prekeys`), MAC в `meta` устарел, сборка откажет `RowMacError «state MAC of the prekey table does not
  match»` и вся транзакция откатится. Пул и эпохи этого не делают (`check_state=not …_state_pending()`,
  `:2506-2507`, `:2193-2194`).
- Rust (`crates\myrtana-store\src\write.rs`, `WriteTx::prekey_verify_rows`, вызывается из `sweep_prekeys` для
  `collect_prekeys` и `collect_all`): `row_mac` всех строк `prekeys` проверяется как раньше; MAC состояния
  сверяется с файлом, только если `prekeys` ещё не менялась в этой транзакции (флаг «грязная», как у пула и эпох),
  и пересчитывается перед `COMMIT` с учётом изменений. Сборка после изменения предключей в той же транзакции
  проходит (тест T13, `crates\myrtana-store\tests\write_failures.rs`).
- Это расхождение с Python, принятое по решению владельца. Байты файла после успешной транзакции те же, что дал бы
  Python без отказа (правило 1 в 12.4); различается только отказ/не отказ. Исправление Python — отдельная задача.

### 12.7 Тестовый план 4.4

Все базы — синтетические: тестовый пароль, фиксированные соль и nonce (подмена `os.urandom` в генераторе Python,
внедряемый источник в Rust). Сравнение — логический дамп (`SELECT *` всех 16 таблиц по первичному ключу и все строки
`meta`), если владелец не выберет побайтное (вопрос 17).

| № | Сценарий | Ожидание |
|---|---|---|
| T1 | Паритет по шагам: один сценарий операций (каждая строка таблицы 12.2) выполняется Python и Rust; дамп после каждого шага | дампы равны на каждом шаге; Python `open` базы Rust проходит, и наоборот (C2, C4) |
| T2 | Принудительный откат в теле: исключение после первой записи группы до пересчёта | файл не изменился (SHA-256 до = после); `open` проходит |
| T3 | Откат на пересчёте: удалить строку `meta` k-й таблицы (k = 1…6) и выполнить транзакцию, меняющую таблицы с 1 по k | `RowMacError «… is missing»`; откатились и `UPDATE meta` таблиц 1…k−1 |
| T4 | Горячий журнал: копия `keys.sqlite` и `keys.sqlite-journal` из хука перед `COMMIT` (процесс Python и Rust) | открытие копии на запись: состояние до транзакции; открытие только на чтение (`read.rs`) — зафиксировать фактическое поведение (вопрос 15) |
| T5 | Убийство процесса (`TerminateProcess`) перед `COMMIT` и после него | до: старое состояние; после: новое; оба открываются Python и Rust |
| T6 | `SQLITE_BUSY` на `COMMIT`: второе соединение держит `SHARED` | откат, файл не изменился, исключение наружу |
| T7 | Два процесса (Python и Rust) пишут без мьютекса | записи сериализуются; итоговая база открывается обоими; MAC согласованы |
| T8 | Подмена между транзакциями: строку таблицы с MAC вернуть к копии из более ранней базы | следующая запись в таблицу — `RowMacError … does not match`, файл не изменился |
| T9 | Рассинхрон `ver` внутри транзакции (тестовый хук меняет `ver` между проверкой и `UPDATE`) | `RowMacError «… row not updated»` / `«… not deleted»`, откат |
| T10 | Групповая транзакция `send_queue_insert` + `messages_put` с повтором `msg_id` в `messages` | `KeyExistsError`; строки очереди нет, `send_queue_state_mac` прежний |
| T11 | `collect_all` при `open(now_ms)` и сбой в сборке пула (испорченная строка `alice_pool`) | удаление предключей и эпох тоже откатилось |
| T12 | Создание: Rust — сбой до ссылки и после ссылки до удаления временного имени; Python — эталон «схема без `meta`» | Rust: `path` нет или он полный; эталон Python: Rust `open` → `metadata: invalid form` |
| T13 | Сценарий вопроса 13: изменение `prekeys`, затем `collect_all` в одной `transaction()` | зафиксировать поведение Python; Rust — по решению владельца |

Эталоны от Python (генератор по образцу `crates\myrtana-store\tests\data\gen_read_db_v2.py`, ревизия
`b5dd3b9865a96a2a`):

- для каждой группы 12.3 и каждой строки таблицы 12.2: база **до** группы, база **после** группы и JSON-дамп обеих
  (входы операции, ожидаемый дамп, SHA-256 баз);
- для T2/T3/T6: база после принудительного отката и её SHA-256. Ожидается равенство с базой «до»; что откат журнала
  восстанавливает файл побайтно, нужно проверить;
- пара «файл + горячий журнал» (T4), снятая с процесса Python, убитого перед `COMMIT`;
- база «схема без `meta`» (T12) — уже описана в 6.1, нужен файл;
- ожидаемые классы и тексты отказов (3.3) для T3, T8, T9, T10.

Где хранить двоичные базы и их размер — вопрос 7.
