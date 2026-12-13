# Ревизия Python-ядра (этап 1.1 порта)

Снимок: `C:\Share\claude\myrtana_pub` (без git; ревизия — хеши файлов ниже). Дата фиксации: 2026-12-02.

## Среда

- Python 3.14.7 (`py -3.14`), зависимости — `requirements.txt` (hash-pinned): cryptography 51.0.0, stem 1.8.2, argon2-cffi 25.1.0.
- Tor: `tor.exe` 0.4.9.17 (`Tor version 0.4.9.17 (git-a00b3e0bd288e9ae)`); SHA-256 (16 симв.) `a6fddb8087ece9e9`. Бандл `tor-expert-bundle-windows-x86_64-16.0.3.tar.gz` — подпись проверена, `tor.exe` и `lyrebird.exe` совпадают с эталонами сборки.

## Прогоны базовой ревизии

- `crypto\v2` без сетевых тестов: `Ran 2393 tests … OK` (`-B`).
- Сетевой набор `run_net_tests.py` с реальным Tor: `Ran 23 tests … OK`, пропусков нет.

## Хеши `requirements.txt` и Python-модулей ядра (не тесты)

| Файл | SHA-256 (16 симв.) |
|---|---|
| `requirements.txt` | a17c47d5d28ab9c7 |
| `crypto\v2\bip39.py` | bbb4b88f48514069 |
| `crypto\v2\card.py` | f3367617ebbff599 |
| `crypto\v2\contacts_file.py` | d751ad31e737ce2d |
| `crypto\v2\core_client.py` | 87837ebaefd2ca7d |
| `crypto\v2\core_entry.py` | 5d5eb93a33ffa4a8 |
| `crypto\v2\core_ipc.py` | 3414240cef7c2a60 |
| `crypto\v2\derive.py` | e2f4abd867439dab |
| `crypto\v2\ed25519_lib.py` | 5fdd692f3cc6940b |
| `crypto\v2\ed25519_strict.py` | e2c9f905661e9ae5 |
| `crypto\v2\epoch.py` | f9701f9524a86626 |
| `crypto\v2\epoch_send.py` | f022eb1b632d5f06 |
| `crypto\v2\fuzz_wire.py` | fed4d8871e284c0e |
| `crypto\v2\gen_negative_vectors.py` | 3e434203de16f91a |
| `crypto\v2\hpke.py` | a57b1a4ab07585a5 |
| `crypto\v2\link.py` | 4855dd061612f07f |
| `crypto\v2\local_ipc.py` | a1eef12fcdd362a5 |
| `crypto\v2\local_ipc_win.py` | 182d0611bff1939b |
| `crypto\v2\manual_check_8dot3.py` | e7b4898ee08481ca |
| `crypto\v2\memlock.py` | 8110dab9f519ae1e |
| `crypto\v2\node_layer.py` | 193584711239bed6 |
| `crypto\v2\node_list.py` | b5b66b380fe9ea6b |
| `crypto\v2\node_lock.py` | e1b865c7c86875a3 |
| `crypto\v2\node_marker.py` | 55027b410dc0adb7 |
| `crypto\v2\onion_transport.py` | cf43972b19527ebe |
| `crypto\v2\outbox.py` | 0b911a568bfc8f1b |
| `crypto\v2\password_policy.py` | 464ec2ea2f8c53c3 |
| `crypto\v2\protocol_a.py` | 4e52596a66e97b94 |
| `crypto\v2\protocol_b1b.py` | c8699a962db22f5a |
| `crypto\v2\protocol_bob_contact.py` | 71fe32aebcd6e48b |
| `crypto\v2\run_net_tests.py` | 2d256480156e4a06 |
| `crypto\v2\safety_number.py` | f392971576bd6ba0 |
| `crypto\v2\storage.py` | b5dd3b9865a96a2a |
| `crypto\v2\tor_bridges.py` | aca1290eeacc9c4b |
| `crypto\v2\tor_control.py` | 1352665a2a48bcaf |
| `crypto\v2\transport.py` | 854d059cfc5b17ed |
| `crypto\v2\ui_about.py` | ac47247eba466a5c |
| `crypto\v2\ui_card.py` | 7e0dbc357de8fd2c |
| `crypto\v2\ui_chat.py` | 184c2da424614524 |
| `crypto\v2\ui_mnemonic.py` | 0c7ef5bccc949e2c |
| `crypto\v2\ui_node.py` | 1f0628a5b4d78763 |
| `crypto\v2\ui_node_select.py` | 5570c4a8d958416e |
| `crypto\v2\ui_texts.py` | 70890b43865dc755 |
| `crypto\v2\wire.py` | f8c3bf786491fedd |
| `crypto\v2\wire_verify.py` | 22f53ee4b493b774 |
