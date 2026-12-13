# Эталонные векторы (этап 1.4 порта)

Копии файлов Python-проекта, зафиксированные на ревизии из `docs\baseline\revision.md`. Файлы не редактировались.

| Файл | Источник |
|---|---|
| `ed25519_negative_vectors.json` | `crypto\v2\` (генератор `gen_negative_vectors.py` воспроизводит файл байт в байт — проверено) |
| `bip39_vectors.json` | `crypto\v2\vectors\` |
| `errors_0x10_0x14.json` | `crypto\v2\vectors\` |
| `ed25519_vectors.inc` | `crypto\v2\vectors\` |
| `vectors-rfc.md`, `vectors-init-stdlib.md`, `vectors-epoch-chain.md`, `vectors-safety-number.md` | `docs\` |
| `key-domains.md` | `docs\` (этап 3.5: сверка меток `myrtana-crypto::labels`) |
| `crypto_kat.txt` | этапы 3.3–3.5: сгенерирован из модулей `crypto\v2` (`derive.py`, `storage.py`, `contacts_file.py`, `epoch.py`, argon2-cffi 25.1.0) скриптом `crates\myrtana-crypto\tests\data\gen_crypto_kat.py` |
| `password_nfc_kek.txt` | нормализация пароля (NFC → UTF-8) и KEK: сгенерирован из копии `crypto\v2\storage.py` (`normalize_password`, `derive_kek`; Python 3.14.7, unicodedata 16.0.0, argon2-cffi 25.1.0; генератор `crates\myrtana-crypto\tests\data\gen_password_nfc_kek.py`, воспроизводит файл байт в байт) |
| `req_bundle_reserved_flags.json` | этап 3 / задача 188: собран по `docs\protocol-v2.md` (раздел 4) вручную, отрицательный вектор (флаги 0x02) |
| `ed25519-rfc8032.json` | этап 3.6 / задача 192: векторы RFC 8032, раздел 7.1 (TEST 1, 2, 3, SHA(abc)); значения перенесены из литералов `RFC8032` в `test_ed25519_strict.py` (через Rust-тесты 191), не пересчитаны и не выдуманы; секретный ключ, публичный ключ, сообщение и подпись в hex |
| `gen_ed25519_parity.py` (в `crates\myrtana-crypto\tests\data\`) | генератор корпуса `ed25519_parity.txt` (SHA-256 `D9E4CC13485E371F`); воспроизводит корпус байт в байт — проверено в задаче 192 |
| `ed25519_parity.txt` (в `crates\myrtana-crypto\tests\data\`, в `vectors\` не переносится) | этап 3.6: корпус паритета Ed25519 (SHA-256 `F46189479DD79B2E`), сгенерирован из `ed25519_strict.py` и `ed25519_lib.py` (cryptography); генератор `gen_ed25519_parity.py` |

`MANIFEST.sha256` — SHA-256 каждого файла (формат `sha256sum`). Проверка: `cargo run -p myrtana-cli -- vectors`.
Тестовые KAT из `test_*.py` сюда не скопированы: они остаются в Python-тестах и сверяются на этапе 3.
| `hpke_vectors.json` | этап 3.7 / задача 193: HPKE, 91 запись (46 принятых, 45 отклонённых) — выход Python `hpke.py` (набор 0x0020/0x0001/0x0003, Base mode): RFC 9180 A.2.1, self-roundtrip, bind, b2_35f/g, memory_hygiene, неканонические u, граничные экспорты, неверные длины и точки малого порядка; генератор `crates\myrtana-crypto\tests\data\gen_hpke_vectors.py` (SHA-256 `ECB0BA1CF7C3E170`), воспроизводит файл байт в байт |
| `bip39_extra_vectors.json` | этап 3.8 / задача 194: BIP-39, 89 записей (48 принятых, 40 отклонённых), таблица `py-isspace`; генератор `crates\myrtana-crypto\tests\data\gen_bip39_extra_vectors.py` (SHA-256 `cd9cf45f894aefa9`); выход Python, сверяет 24 записи `bip39_vectors.json` |
| `safety_number_vectors.json` | этап 3.8 / задача 194: Safety Number, 61 запись (41 принятая, 19 отклонённых), таблица `py-isdigit-ranges`; генератор `gen_safety_number_vectors.py` (SHA-256 `de6684cc14ecb08c`) |
| `password_policy_vectors.json` | этап 3.8 / задача 194: политика пароля, 36 записей (20 принимаются, 16 отклоняются), граница 12 символов, NFC; генератор `gen_password_policy_vectors.py` (SHA-256 `f975091bfcb50ef5`) |
| `mac_wrap_v2.json` | задача 207: MAC строк и обёртки формата 2 (`status_mac_key`, `meta_mac`, `row_mac` шести таблиц, `*_state_mac` для пустой и одно-строчной таблицы, обёртки prekeys/epoch_keys/send_queue, `WRAP_INFO_*` и префиксы в hex), 53 записи; значения считают функции `crypto\v2\storage.py` на фиксированных входах; AEAD-блобы не вычислялись (nonce там `os.urandom` внутри `KeyStore`). Перегенерация: `py -3 -I crates\myrtana-store\tests\data\gen_mac_wrap_vectors.py` (воспроизводит файл байт в байт — проверено двумя прогонами). Генератор в MANIFEST не внесён: загрузчик `vectors` не принимает имена с путём. |

Задача 207б (дополнение к `mac_wrap_v2.json`, теперь 58 записей): добавлены `row_mac.messages` (`storage.py:1369`), `epoch_aad` (66 Б, `storage.py:2687–2688`, `2739–2740`), `alice_pool_aad` (`storage.py:1027`, общая `_aad`, совпадает с `prekeys_aad`) и AEAD-блобы `aead.epoch_keys`, `aead.send_queue` (ключ, nonce, AAD, открытый текст, шифротекст и тег). **Nonce в этих AEAD-векторах фиксированный (`os.urandom` подменён в генераторе) и только для векторов; в `KeyStore` nonce случайный.** Абзац выше про «AEAD-блобы не вычислялись» устарел для этих двух блобов. Перегенерация воспроизводит файл байт в байт — проверено двумя прогонами.

Флаг `nonce_fixed_for_vectors_only` в `mac_wrap_v2.json` записан строкой `"true"` (не литералом JSON): он служит только для векторов, в `KeyStore` nonce случайный. Значение флага не проверяется тестами; проверяются ключ, nonce, AAD, открытый текст, шифротекст и тег.
