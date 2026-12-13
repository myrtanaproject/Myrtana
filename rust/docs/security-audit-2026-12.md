# Аудит безопасности Rust-кода (задача 282, этап 10.2)

Дата: 2026-12-11. Режим: только чтение (код не менялся, сборка и тесты не запускались, серверы и
живые узлы не трогались). Секреты в документ не выводились: только имена, файлы, строки, описания.

Объём: все крейты `crates\*`, исходники `src\` (каталоги `tests\` — только для пункта 1).
Приоритет: `myrtana-crypto`, `myrtana-proto`, `myrtana-store`, `myrtana-ipc`, `myrtana-tor`,
`myrtana-core`, `myrtana-memlock` (только как граница `unsafe`), `myrtana-window`.

Риск: **высокий** — удалённая атака или раскрытие ключей без доступа к машине; **средний** — утечка
секретов или метаданных при локальном доступе/дампе памяти, обход защиты при гонке; **низкий** —
остаточный риск, гигиена, защита в глубину.

## 1. Таблица находок

| ID | Файл:строка | Описание | Риск | Предложение | Статус |
|---|---|---|---|---|---|
| SEC-01 | `myrtana-ipc\src\local_ipc.rs:337-339`, `:367`; `core_ipc.rs:108-117`, `:260-285`, `:426-440`; `json.rs:389-437`; `myrtana-core\src\commands.rs:1275`; `myrtana-ipc\src\core_client.rs` (клиентская сторона) | Пароль и мнемоника идут по IPC в JSON. Кадр `read_frame` (`Vec<u8>`), кадр `write_frame` (копия в `frame`), разобранный `Map` (`Json::Str`), строки парсера (`String::push_str` с перевыделением) и байты ответа `create_node` (мнемоника, `Json::from(words.as_str())`) — обычные буферы без стирания. `secret_str` (`commands.rs:1115`) оборачивает в `Zeroizing` только итоговую строку; исходный кадр и промежуточные копии остаются в куче после `drop`. | средний | Кадры приёма/передачи — `Zeroizing<Vec<u8>>`; в `json::Parser::string` — заранее вычисленная ёмкость или `Zeroizing<String>` с ростом через стирающую копию (как `push_secret` в `argon2id.rs`); вариант `Json::Secret(Zeroizing<String>)` или стирание `Map` при `Drop`; то же в `CoreClient` и в окне. | открыто |
| SEC-02 | `myrtana-window\src\main.rs:600-604`, `:616`, `:1196-1212`, `:1606-1611`, `:1768-1769`, `:1795`, `:1871`, `:1889-1890`, `:1916`, `:220-224`, `:470`, `:479`; `restore.rs:152-155`, `:209-214` | Окно хранит пароль, повтор пароля, слова восстановления и показанную мнемонику в обычных `String`/`Vec<String>`. `.clear()` (`:1208`, `:1711`, `:1719-1720`, `:1864`, `:1908-1909`, `:1917`) не стирает байты. `wipe_text` пишет `'\0'` обычной записью — запись без последующего чтения может быть удалена оптимизатором. `Request::Open/Create/Restore` переносят пароль в `Json::from` без стирания. Мнемоника форматируется `format!` в каждом кадре (`:1199`). `egui::TextEdit` держит историю отмены (undoer) с копиями введённого пароля. | средний | Поля — `Zeroizing<String>`; стирание — `zeroize::Zeroize` (volatile); после отправки — сброс `TextEditState` (undoer) для полей пароля и слов; подписи слов строить один раз в `Zeroizing<String>`; `Request` с `Zeroizing<String>`. | открыто |
| SEC-03 | `myrtana-tor\src\node.rs:60-62`, `:95-98`, `:636`, `:663-672`; `myrtana-memlock::listener_pids` (вне Windows — `None`) | Linux/не-Windows: владелец SOCKS-порта не проверяется (`check_port_owner_with(None, …)` = `Ok`). Между `free_port()` (bind/освобождение) и bind в tor локальный процесс может занять порт; отправитель (`OnionSender`) тогда отдаёт ему SOCKS CONNECT с onion-адресами контактов (метаданные, граф контактов) и зашифрованные пакеты. ControlPort защищён проверкой SERVERHASH SAFECOOKIE, SOCKS — ничем. | средний | Linux: `SocksPort unix:<приватный каталог 0700>/socks` (tor ≥ 0.2.6) или `SocksPort auto` + `ControlPortWriteToFile`/`GETINFO net/listeners/socks`; либо проверка владельца через `/proc/net/tcp` → inode → `/proc/<pid>/fd`. | открыто |
| SEC-04 | `myrtana-core\src\commands.rs:1284-1285` | `canonical_mnemonic`: `mnemonic.nfkd().collect()` и `to_lowercase()` растят `String` с перевыделением; освобождённые промежуточные буферы с фрагментами мнемоники не стираются (итог — в `Zeroizing`). В `bip39::nfkd_secret` это уже решено точным резервом. | низкий | Тот же приём, что `nfkd_secret` (`bip39.rs:148-155`): сначала длина, затем `Zeroizing::new(String::with_capacity(len))`; нижний регистр — посимвольно в буфер заранее известной ёмкости. | открыто |
| SEC-05 | `myrtana-crypto\src\hpke.rs:68`; `ed25519.rs:258`; `myrtana-core\src\node.rs:70-71` | Копии секретов на стеке без стирания: `mul_clamped(*sk.expose_secret())` и `Scalar::from_bytes_mod_order(*scalar.expose_secret())` передают ключ по значению; `PinnedSeed::new` перемещает `Key32` в `Box` (перемещение = `memcpy`, исходные байты на стеке остаются). Состояние `Hmac<Sha512>` в PBKDF2 не стирается (документировано, `pbkdf2.rs:8-10`). | низкий | Принять как остаточный риск или: `Box<Key32>` создавать сразу на куче (`Box::new(Key32::zero())` + заполнение), временные массивы — в `Zeroizing<[u8;32]>` с явной передачей копии. | открыто |
| SEC-06 | `myrtana-core\src\imports.rs:63-65`; `myrtana-proto\src\card.rs:177-182`; `myrtana-proto\src\pending.rs:130-132`; `myrtana-crypto\src\safety_number.rs:92-97` | Сравнение «в постоянное время» написано вручную четыре раза (`fold(|acc| acc | x^y) == 0`) без барьера оптимизации; в `myrtana-store\src\mac.rs:215` уже используется `subtle::ConstantTimeEq`. Сравниваются токены импорта, контрольные суммы карточек, nonce, Safety Number. | низкий | Одна функция на `subtle::ConstantTimeEq` (крейт уже в lock-файле), вызовы заменить. | открыто |
| SEC-07 | `myrtana-crypto\src\bip39.rs:169-173`, `:184` | `mnemonic_to_entropy`: поиск слова в `HashMap` и ранний выход на первом неизвестном слове, сравнение контрольной суммы `!=` — время зависит от мнемоники (локальный канал по времени). | низкий | Принять (локальная операция, мнемоника вводится владельцем) или проходить все 12 слов без раннего выхода и сравнивать через `subtle`. | открыто |
| SEC-08 | `myrtana-store\src\lib.rs:516` (ACL только на `keys.sqlite`); `myrtana-core\src\commands.rs:295-302`; `myrtana-tor\src\node.rs:101-130` | Windows: ACL «только владелец» ставится на сам `keys.sqlite`; каталог узла создаётся `create_dir_all` с наследуемыми правами, поэтому журнал отката SQLite (`keys.sqlite-journal`, страницы базы с обёрнутыми ключами и метаданными) при записи получает ACL каталога. Временный каталог tor на Windows без явного ACL (режим 0700 — только на Unix), в нём `control_auth_cookie`. | низкий | При создании каталога узла — защищённый DACL с наследованием «только владелец» (`myrtana_memlock::acl` для каталога); каталог tor — то же. | открыто |
| SEC-09 | `myrtana-tor\src\node.rs:513-515`, `:767-769`, `:424-434`, `:645-655` | Временный каталог tor (`torrc` со строками мостов, `tor.log`, `DataDirectory` с cookie) удаляется только в `stop()`. При аварийном завершении сервера Job Object убивает tor, но каталог `myrt_tor_*`/`myrt_socks_*` остаётся в `%TEMP%`. | низкий | При старте удалять устаревшие каталоги с этими префиксами текущего пользователя; журнал tor писать только при необходимости. | открыто |
| SEC-10 | `myrtana-tor\src\node.rs:496-498` | `TorNode::log_text()` возвращает `tor.log` без `scrub_log`, хотя `TorNode` с `network=true` тоже читает `bridge_config()` (`:404`); `SocksTor::log_text()` чистит (`:751-757`). Сейчас в продукте не вызывается. | низкий | Хранить список мостов в `TorNode` и применять `scrub_log`, либо убрать публичный метод. | исправлено (задача 285) |
| SEC-11 | `myrtana-store\src\write.rs:494-560`; `read.rs:989-1015`; `lib.rs:302`, `:350-420`; `myrtana-crypto\src\hpke.rs:194-274`; `myrtana-proto\src\loopback.rs:399-406`, `:1455-1459`, `:1492-1497` | Тестовые API собираются в продуктовые библиотеки: открытие хранилища по KEK в обход Argon2id (`__open_for_write_with_kek*`, `__open_read_only_with_kek`, `__create_keystore_with_kek*`), сырое `__connection`, `hpke::test_key_schedule`/`test_exporter_secret`, весь модуль `proto::loopback`, где `NodeConfig`/`NodeSpec`/`Spec` имеют `#[derive(Debug)]` на сырых `ik_seed`, `onion_seed`, `kek` (`[u8; 32]`). | низкий | Закрыть фичей (`test-hooks`/`testing`, как `journal_hooks`), `loopback` — под `cfg(any(test, feature = "loopback"))`; ручной `Debug` без ключей. | открыто |
| SEC-12 | `myrtana-ipc\src\json.rs:19`, `:34` | `Json` и `Map` имеют `#[derive(Debug)]` и несут пароль/мнемонику в аргументах команд; любой `{:?}` по аргументам выведет секрет. Сейчас таких выводов в продукте нет (проверено grep `:?`). | низкий | Ручной `Debug` для `Map` (ключи и типы без значений строк) или отдельный секретный вариант. | исправлено (задача 285) |
| SEC-13 | `myrtana-wire\src\lib.rs`; `myrtana-store\src\lib.rs`; `myrtana-window\src\main.rs`/`lib.rs`; `myrtana-cli\src\lib.rs`/`main.rs`; `myrtana-lock\src\lib.rs`; `xtask\src\main.rs` | Нет `#![forbid(unsafe_code)]` (есть в core, crypto, ipc, proto, server, tor). `unsafe` там сейчас нет, правило «unsafe только в memlock» держится только на ревью. | низкий | Добавить `#![forbid(unsafe_code)]` во все крейты, кроме `myrtana-memlock` (в тестах wire — `allow` на файл `fuzz_deterministic.rs`). | исправлено (задача 285) |
| SEC-14 | `myrtana-ipc\src\core_ipc.rs:158-187`; `myrtana-core\src\commands.rs:148`, `:157`; `myrtana-core\src\node.rs:10-12` | Роль «окно» определяется по SID/uid клиента = учётная запись процесса: любой процесс того же пользователя — «окно». `open_node`/`create_node`/`close_node`/`send`/`queue`/`queue_state` без проверки роли (паритет с Python). Нет ограничения частоты `open_node` (два Argon2id по 64 MiB на вызов) — перебор пароля и нагрузка от процесса того же пользователя. | низкий | Принято: процесс того же пользователя и так читает `keys.sqlite` и память. При желании — счётчик неудачных `open_node` с задержкой. | принято |
| SEC-15 | `myrtana-ipc\src\socket_unix.rs:35-41`, `:143-155`, `:212` | Без `XDG_RUNTIME_DIR` сокет создаётся в общем `/tmp` с предсказуемым именем: другой пользователь может заранее создать живой сокет → отказ в обслуживании (`channel is already in use`). Утечки нет: клиент проверяет uid сервера. `close()` удаляет путь без проверки, что это свой сокет. | низкий | Каталог `/tmp/myrtana-<uid>` с режимом 0700 и проверкой владельца; удалять только свой inode. | исправлено (задача 285) |
| SEC-16 | `myrtana-cli\src\lib.rs:248-256` | Файл пароля: права проверяются по пути (`is_restricted_to_current_user(path)`), затем файл открывается заново (`File::open(path)`) — окно TOCTOU (подмена файла/ссылки между проверкой и открытием). | низкий | Открыть файл один раз и проверять права по дескриптору (`fstat` / `GetSecurityInfo`), отказывать на ссылках. | исправлено (задача 285) |
| SEC-17 | `myrtana-store\src\lib.rs:779-782` | При неудаче удаления временного файла в stderr печатается полный путь (`self.path.display()`) — путь профиля в журнале, вопреки правилу «без путей». Секретов нет. | низкий | Печатать только факт без пути. | исправлено (задача 285) |

Исправления задачи 285 (2026-12-11; архивы `docs\archive\*_2026-12-11_pre-285.*`):

- SEC-10: `TorNode` хранит строки мостов последнего `start` и `log_text()` чистит журнал
  `scrub_log` (общая функция `scrubbed_log` с `SocksTor`). Тест `node::tests::tor_node_log_text_scrubs_bridges`.
- SEC-12: ручной `Debug` для `Json` и `Map` (форма прежняя); значение ключа-секрета
  (`json::is_secret_key`: `pass`, `pwd`, `mnemonic`, `phrase`, `card`, `token`, `secret`, `seed`,
  `kek`, `private`) выводится как `"***"`. Тесты `myrtana-ipc\tests\debug_285.rs`.
- SEC-13: `#![forbid(unsafe_code)]` в wire, store, window (lib, main), cli (lib, main), lock, xtask.
  Тест wire `fuzz_deterministic.rs` — отдельный крейт теста, правка не нужна.
- SEC-15: каталог сокета `$XDG_RUNTIME_DIR/myrtana` или `$HOME/.local/share/myrtana`, режим 0700,
  проверка владельца и «не ссылка»; без обеих переменных — ошибка, не `/tmp`; `close()` удаляет путь,
  только если это свой inode. Отступление: имя сокета осталось `myrtana-<name>.sock` без PID/случайного
  суффикса — клиент находит сервер по имени канала; в каталоге 0700 чужой пользователь имя не займёт.
  Тесты `myrtana-ipc\tests\socket_dir_285.rs` (Linux).
- SEC-16: файл пароля открывается один раз; POSIX — режим по дескриптору (`File::metadata`) и
  совпадение `dev`/`ino` с `lstat` пути (ссылка или подмена — отказ); Windows — дескриптор с
  `FILE_SHARE_READ` и `FILE_FLAG_OPEN_REPARSE_POINT` (файл нельзя заменить/переименовать, пока он
  открыт; ссылка не разыменовывается), ACL читается по закреплённому пути (без нового `unsafe`;
  `GetSecurityInfo` по дескриптору не добавлялся). Тесты `core_cli::toctou_285` (Linux).
- SEC-17: в stderr — только код ОС (или вид ошибки), без пути. Тест в `myrtana-store` `lib.rs`.

## 2. Результаты по пунктам проверки

### 2.1. `unsafe` вне `myrtana-memlock`

Grep `\bunsafe\b` по `crates\` (без memlock):

- `myrtana-crypto` 1 — комментарий (`tests\memory_zeroize.rs:2`);
- `myrtana-ipc` 2 — комментарии (`src\lib.rs:8`, `src\pipe_win.rs:16`) + `Cargo.toml:10`;
- `myrtana-tor` 4 — комментарии (`src\bridges.rs:8`, `src\path.rs:103`, `tests\bridges_232.rs:7`,
  `tests\secrets_232.rs:9`) + `Cargo.toml:17`;
- `myrtana-window` 1 — комментарий (`src\chats.rs:233`);
- `myrtana-wire` 5 — реальный код, только тест `tests\fuzz_deterministic.rs:51-63`: `unsafe impl
  GlobalAlloc` (1), `unsafe fn alloc/dealloc` (2), блоки `unsafe { System.alloc/dealloc }` (2) —
  счётчик выделений, принято (А-01).

Реальных `unsafe` в `src\` вне memlock: **0**. `#![forbid(unsafe_code)]` есть в core, crypto, ipc,
proto, server, tor; нет в wire, store, window, cli, lock, xtask (SEC-13). В memlock —
`deny(unsafe_op_in_unsafe_fn)` и `deny(clippy::multiple_unsafe_ops_per_block)` (содержимое memlock
вне объёма аудита).

### 2.2. Секреты через границы

- Типы: `SecretBytes<N>`/`Key32` — `ZeroizeOnDrop`, не `Clone`, `Debug` без содержимого
  (`secret.rs`). Ручной редактирующий `Debug`: `MacKeys`, `ContactsKeys`, `ContactsFileKeys`,
  `Seeds`, `hpke::Context`, `PinnedSeed`, `Cookie`, `Challenge`, `NodeSeed`, `TorNode`,
  `AddOnionReply`, `BridgeConfig`, `Peer`, `PipeConnection`, `FileContact`, `Reply`. `Prk` —
  `derive(Debug)` поверх редактирующего `Key32` (безопасно). `KeyScheduleValues` — `derive(Debug)`
  поверх секретных типов (безопасно; тестовый API, SEC-11). Сырые ключи с `derive(Debug)` — только в
  `proto::loopback` (SEC-11). `Json`/`Map` — SEC-12.
- Ядро: пароль/мнемоника переводятся в `Zeroizing<String>` (`secret_str`), пароль уходит в поток узла
  и стирается после открытия (`node.rs:313-326`); KEK файла контактов — `PinnedSeed` (закреплён и
  стирается). Утечки до этого места — SEC-01, SEC-04.
- Окно — SEC-02. CLI: пароль только из файла с правами «только владелец», в аргументах командной
  строки пароль запрещён (`ERR_PASSWORD_ARG`), буфер чтения в `Zeroizing` с полным резервом.
- Журнал (`core\src\journal.rs`): записи — только `&'static str` коды, секреты попасть не могут.
  Других логгеров нет; `eprintln!` — `cli\main.rs:23`, `server\main.rs:60,76` (тексты ошибок без
  данных), `store\lib.rs:779` (путь, SEC-17).
- `Command::args`: tor — только `-f <torrc>` и `--version`; окно запускает сервер без аргументов
  (переменные окружения: имя канала и переменные tor). Секретов в аргументах нет.
- `tor.log`: мосты чистятся в `SocksTor::log_text` (`scrub_log`); `TorNode::log_text` — SEC-10;
  файл на диске — SEC-09.

### 2.3. Криптография

- Ed25519: единственная проверка — `crypto::ed25519::check_signature` = строгие предпроверки
  (длины, `S < L`, каноничность и малый порядок `A` и `R`) + `VerifyingKey::verify_strict`
  (`ed25519.rs:191-244`). Ядро подключает её через `CryptoVerifier` (`core\src\ed25519.rs`),
  `myrtana-wire` по умолчанию — `UnavailableVerifier` (отказ). Прямых `.verify(` нет.
  `library_verify_raw` публична, но вызывается только из `check_signature` (принято, А-02).
- AEAD (ChaCha20-Poly1305): nonce записей хранилища — 12 случайных байт из `NonceSource`
  (в продукте — `getrandom` через `OsRandom`, `server\lib.rs:24-31`, `core\node.rs:320-324`);
  файл контактов — случайный nonce на каждый экспорт; эпохи — nonce выводится из MK_i, уникален для
  (эпоха, i); состояние отправки только в памяти, после перезапуска — новая эпоха со свежим
  `epoch_id` и эфемерным ключом HPKE; индекс «сжигается» до подписи (`epoch_send.rs:206-229`). AAD:
  заголовок конверта; `epoch_aad` (контакт, эпоха, индексы, время); `send_queue_aad(msg_id)` +
  ключ-обёртка на (контакт, msg_id); поля адресной книги — метка поля + IK; тело сообщения —
  IK ‖ msg_id ‖ направление; файл контактов — заголовок. `open` проверяет тег до выдачи текста,
  результат в `Zeroizing`. Нарушений не найдено.
- HPKE: RFC 9180 Base, DHKEM(X25519, HKDF-SHA256) 0x0020, HKDF-SHA256 0x0001, ChaCha20-Poly1305
  0x0003 (только `suite_id`, используется лишь `Export`); отказ на нулевом DH (малый порядок),
  длины ключей проверяются (`hpke.rs:58-75`). Соответствует спецификации.
- Argon2id: `M_KIB = 65536` (64 MiB), `T_COST = 3`, `P_LANES = 4`, версия 0x13, соль 16, выход 32
  (`argon2id.rs:29-35`), параметры — константы, из файлов не читаются (заголовок файла контактов
  обязан совпасть с константами, `contacts_file.rs:293-296`); пароль NFC, рабочая память 64 MiB
  стирается. Совпадает с ожидаемым.
- Постоянное время: MAC хранилища — `subtle::ConstantTimeEq` (`store\mac.rs:215`); SAFECOOKIE —
  `Mac::verify_slice` (`safecookie.rs:213-220`); файл контактов — `mac_eq`. Самописные сравнения —
  SEC-06; BIP-39 — SEC-07. Поиск `==`/`!=` на MAC/тегах/токенах дал только публичные данные
  (SHA-256 словаря, контрольная сумма onion-адреса, длина cookie).

### 2.4. Права файлов

- `keys.sqlite`: временный файл создаётся `create_new`, ДО записи ключей —
  `acl::restrict_to_current_user` (Windows: защищённый DACL с одним ACE текущего пользователя; Unix:
  0600), отказ при ошибке; затем `hard_link` без перезаписи (`store\lib.rs:495-545`). Журнал при
  построении выключен (`journal_mode = OFF`), `secure_delete = ON`. Журнал рабочих транзакций и
  каталог — SEC-08.
- Файл пароля CLI: принимается только при правах «только владелец» (проверка чтением ACL/режима);
  TOCTOU — SEC-16.
- `nodes.json`: `%LOCALAPPDATA%\Myrtana` (наследуемый ACL профиля), временный файл — `create_new`,
  Unix 0600, `rename` (`node_marker.rs:436-482`); содержит только пути (А-15).
- Файл контактов: Unix 0600, Windows — ACL каталога; содержимое зашифровано (А-14).
- Канал: Windows — DACL `D:P` с SID-ами ролей, `FILE_FLAG_FIRST_PIPE_INSTANCE`,
  `PIPE_REJECT_REMOTE_CLIENTS`; Unix — сокет 0600 + `SO_PEERCRED`.

### 2.5. Канал IPC

- Проверка клиента: Windows — SID клиента (имперсонация) против списка роли, чужой отключается до
  чтения; клиент проверяет SID владельца процесса сервера, уровень `SECURITY_IDENTIFICATION`
  (`pipe_win.rs`). Unix — uid по `SO_PEERCRED` с обеих сторон; macOS — отказ всем.
- Роли команд: `window_only` → `FORBIDDEN_ROLE` до разбора аргументов; без роли — 6 команд
  (SEC-14, принято). `shutdown` не зарегистрирован.
- Неизвестная команда — `UNKNOWN_CMD`; не-JSON/не-объект — `BAD_REQUEST`; лишние/недостающие
  аргументы — `BAD_ARG`; паника обработчика — `INTERNAL` без текста.
- Лимиты: кадр транспорта ≤ `MAX_MESSAGE` = 1 MiB (проверка длины до выделения); сообщение
  протокола ≤ `MAX_REQUEST` = 64 KiB; глубина JSON ≤ 512; ожидающих клиентов ≤ 4, лишние
  закрываются; простой 30 с при ожидающих; таймаут вызова клиента 15 с.

### 2.6. Tor

- `ControlPort 127.0.0.1:<port>` + `CookieAuthentication 1` (`node.rs:424-426`, `:640`); только
  SAFECOOKIE, SERVERHASH проверяется в постоянное время ДО отправки производного от cookie
  (`safecookie.rs`, `control.rs:249-280`); cookie — из своего `DataDirectory`; на Windows владелец
  порта проверяется (`check_port_owner`). Открытого управляющего порта без аутентификации нет.
  `SocksTor` без `control` — `ControlPort 0`.
- `DisableNetwork 1`, если `network = false` (`node.rs:428`, `:649`).
- Ключ ADD_ONION — `Flags=DiscardPK`, команда и base64 ключа в `Zeroizing`/`SecretCommand` с
  точной ёмкостью; адрес сверяется с выведенным.
- Мосты: в журнал/ошибки/`Debug` не попадают (ошибки — номер строки, `BridgeConfig` — число);
  на диске — `torrc` и `tor.log` во временном каталоге (А-13, SEC-09, SEC-10).
- Linux: владелец SOCKS-порта не проверяется — SEC-03.

### 2.7. Отказ в обслуживании

- Входящие пакеты: длина кадра ≤ `MAX_PACKET` (3749) и ≥ минимума типа до чтения тела
  (`tor\frame.rs:103-127`); строки управляющего порта ≤ 16 KiB, ответ ≤ 1 MiB.
- Слушатель: соединений ≤ 64 (1..256 через окружение), кадров на соединение ≤ 32, чтение 20 с,
  простой 10 с, жизнь соединения 60 с, таймаут маршрута.
- Очереди: TOFU ≤ 8, ожидающие контакты ≤ 20, ограничитель REQ_CONTACT ≤ 4096 записей, импорт
  карточек ≤ 8, пропуск в цепочке ≤ 49, индекс эпохи ≤ 50, файл контактов ≤ 1 MiB / 2000 записей.
- Нерешённое: частота `open_node` по IPC (SEC-14, принято).

### 2.8. Ошибки и паника в пути внешних данных

В `myrtana-proto`, `myrtana-wire`, `myrtana-ipc`, `myrtana-core` (включая `net.rs`), вне тестов:

- `myrtana-core\src\ed25519.rs:42` — `panic!` при расхождении кодов причин двух крейтов;
  документированный инвариант (`# Panics`), покрыт тестами (`reason_codes.rs`), принято (А-03).

Остальные `unwrap`/`expect`/`assert` в этих крейтах — только в `#[cfg(test)]`
(`wire\src\lib.rs` 95 вхождений, `wire\src\verify.rs:286`, заглушки `2 + 2`).

На пути внешних данных в зависимых крейтах — инварианты фиксированных размеров (принято, А-04):
`crypto\ed25519.rs:195` (после проверки длины 64), `crypto\hpke.rs:79` (`Key32` → ключ X25519),
`tor\safecookie.rs:172` (HMAC принимает ключ любой длины). Индексы `lines()[0]` в
`tor\onion.rs:153`, `tor\safecookie.rs:147`, `tor\reply.rs:71` — `Reply` по построению не пуст
(А-12). Вне пути внешних данных: `store\write.rs:809` `unreachable!` (инвариант),
`server\lib.rs:29` `expect` при отказе ОС-генератора (намеренный отказ закрытием, А-05),
остальные `expect` в `crypto` — фиксированные размеры HKDF/SHA-2.

## 3. Принято без изменений

| ID | Где | Обоснование |
|---|---|---|
| А-01 | `myrtana-wire\tests\fuzz_deterministic.rs:51-63` | `unsafe impl GlobalAlloc` — тестовый счётчик выделений поверх `System`, в продукт не входит. |
| А-02 | `myrtana-crypto\src\ed25519.rs:212` | `library_verify_raw` без предпроверок публична для тестов/отчётов; в протоколе вызывается только из `check_signature`. |
| А-03 | `myrtana-core\src\ed25519.rs:42` | Паника при расхождении таблиц кодов — дефект сборки, а не входных данных; документирована, ловится тестами; запрос IPC/пакет её не вызывают при согласованных крейтах. |
| А-04 | `crypto\ed25519.rs:195`, `crypto\hpke.rs:79`, `:118`, `:265`, `:270`, `crypto\hkdf.rs:22`, `:46`, `:56`, `crypto\derive.rs:62`, `crypto\epoch.rs:33`, `:53`, `crypto\pbkdf2.rs:21`, `:23`, `crypto\bip39.rs:91`, `store\mac.rs:204`, `:311`, `:667`, `store\write.rs:315`, `tor\safecookie.rs:172` | `expect` на инвариантах типов (фиксированные длины, HMAC с ключом любой длины). |
| А-05 | `myrtana-server\src\lib.rs:29` | Без ОС-генератора ключи предсказуемы; остановка — правильная реакция. |
| А-06 | `myrtana-store\src\write.rs:809` | `unreachable!` — ветка обработана выше в той же функции. |
| А-07 | `myrtana-tor\src\node.rs:424-426`, `:640` | ControlPort только на 127.0.0.1, `CookieAuthentication 1`, только SAFECOOKIE с проверкой SERVERHASH; cookie в приватном временном каталоге. |
| А-08 | AEAD во всех вызовах (п. 2.3) | Случайные 96-битные nonce из ОС-генератора, объём шифрований далёк от предела; эпохи — выводимые уникальные nonce; AAD привязывает строку/поле/заголовок. |
| А-09 | `myrtana-crypto\src\argon2id.rs:29-35` | 64 MiB, t=3, p=4, v0x13 — как в спецификации; параметры не берутся из файлов. |
| А-10 | `myrtana-crypto\src\hpke.rs` | Набор HPKE соответствует разделу 17.3 и RFC 9180. |
| А-11 | SEC-14 | Проверка роли «окно» по SID/uid учётной записи и команды без роли — паритет с Python; процесс того же пользователя имеет доступ к файлам и памяти и без канала. |
| А-12 | `tor\onion.rs:153`, `tor\safecookie.rs:147`, `tor\reply.rs:71` | `Reply` создаётся только `ReplyFramer` при завершающей строке, документировано «Never empty». |
| А-13 | `myrtana-tor\src\node.rs:431-434`, `:652-655` | Строки мостов в `torrc` на время работы — требование tor; каталог приватный (Unix 0700, Windows — `%TEMP%` профиля), удаляется в `stop()` (остаток после сбоя — SEC-09). |
| А-14 | `myrtana-core\src\contacts_file.rs:453-462` | Файл контактов на Windows наследует ACL выбранного пользователем каталога; содержимое — Argon2id + ChaCha20-Poly1305 + SHA-256, без ключей хранилища. |
| А-15 | `myrtana-store\src\node_list.rs:236-237` | `nodes.json` — только пути узлов, в `%LOCALAPPDATA%` пользователя. |

## 4. Не проверено

- Внутренности `myrtana-memlock` (обоснования `SAFETY` у Win32/libc-вызовов) — вне объёма задачи.
- Зависимости: `cargo audit` / `cargo deny` не запускались (режим только чтения, без сети и сборки).
- Логика протокола (повторы, состояния TOFU/контактов, сборщики мусора хранилища) — проверены только
  лимиты, AEAD/AAD и отсутствие паник; построчная проверка границ срезов парсера `myrtana-wire`
  не делалась (опора: отсутствие `unwrap`, `get`/`try_into` и фаззинг-цели `wire`, `wire_verify`).
- `myrtana-store\src\read.rs` и `write.rs` (≈5,4 тыс. строк) просмотрены выборочно: AEAD, nonce,
  права, `expect`/`unreachable`.
- Поведение `egui` (копии текста полей в памяти библиотеки) — по документации, без проверки кода
  egui.

## 5. Счётчики

- Находки (таблица, 17): высокий — **0**; средний — **3** (SEC-01, SEC-02, SEC-03); низкий — **14**
  (SEC-04 … SEC-17), из них открыто 7, исправлено 6 (задача 285: SEC-10, 12, 13, 15, 16, 17),
  принято 1 (SEC-14). Принято без изменений (раздел 3) — 15.
- `unsafe` вне `myrtana-memlock`, реальные: в `src\` — **0**; в тестах — **1 файл**
  (`myrtana-wire\tests\fuzz_deterministic.rs`: 1 `unsafe impl`, 2 `unsafe fn`, 2 блока; принято).
  Остальные вхождения grep (crypto 1, ipc 2, tor 4, window 1) — комментарии.
- `unwrap`/`expect`/`panic!`/`unreachable!` в пути внешних данных (proto, wire, ipc, core включая
  `net`; вне тестов): **1** (`core\src\ed25519.rs:42`, документированный инвариант). Дополнительно в
  зависимых крейтах на том же пути: **3** `expect` на инвариантах размеров (`crypto\ed25519.rs:195`,
  `crypto\hpke.rs:79`, `tor\safecookie.rs:172`). Находок по пункту 8 — 0.
