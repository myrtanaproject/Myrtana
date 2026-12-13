//! Task 237: the password of `myrtana-cli call` is not taken from the command line; it comes from
//! a file (`--password-file PATH`) accessible only to the current user.
//!
//! Platforms: everything runs on Windows and POSIX, except `wide_rights_file_is_refused`, which is
//! `#[cfg(unix)]`: a wide file there is made with `chmod 0644` from std; on Windows a wide ACL
//! cannot be made without Win32 calls (and Win32 stays in `myrtana-memlock`), so the Windows
//! case of "wide rights" is covered only by the unit tests of `myrtana-memlock`.
//! Not covered (known): the race between the check of the rights and the read (TOCTOU), and a
//! runtime test of the zeroing of the password in memory (the type is hidden). Zeroing is checked
//! by type only: `read_password_file_zeroizing` returns `Zeroizing<String>` (see src/lib.rs).
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use myrtana_cli::core_cli::{
    CallArgsError, EXIT_ARGS, EXIT_FAILED, PASSWORD_FILE_FLAG, PASSWORD_FILE_MAX, PASSWORD_KEY,
    PasswordFileError, is_password_key, parse_call, parse_call_args, read_password_file,
    run_call_with,
};
use myrtana_ipc::{IpcError, LocalConnection};

const PASSWORD: &str = "SYNTHETIC-PASSWORD-237";

const TEXT_ARG: &str = "refused: a password is not accepted on the command line (it is visible \
in the process list); put it in a file readable only by the current user and pass --password-file PATH";
const TEXT_RIGHTS: &str = "refused: the password file must be accessible only to the current user \
(POSIX mode 0600, Windows: owner-only ACL)";
const TEXT_READ: &str = "the password file cannot be read";
const TEXT_FORMAT: &str = "the password file is empty, larger than 4096 bytes or not UTF-8";

fn argv(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

/// A temporary file removed on drop.
struct TempFile(PathBuf);

static COUNTER: AtomicU32 = AtomicU32::new(0);

impl TempFile {
    /// A file with `content`; `restrict`: rights of the owner only.
    fn new(content: &[u8], restrict: bool) -> TempFile {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "myrtana_password_237_{}_{n}.txt",
            std::process::id()
        ));
        std::fs::write(&path, content).expect("write the temporary password file");
        let f = TempFile(path);
        if restrict {
            myrtana_memlock::acl::restrict_to_current_user(&f.0).expect("restrict the file");
        }
        f
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn arg(&self) -> String {
        self.0.to_str().expect("UTF-8 temp path").to_owned()
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A core that never answers and records what is sent to it.
struct Recorder {
    closed: AtomicBool,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl LocalConnection for Recorder {
    fn recv_bytes(&self) -> Result<Vec<u8>, IpcError> {
        while !self.closed.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(10));
        }
        Err(IpcError::channel("connection closed"))
    }

    fn send_bytes(&self, data: &[u8]) -> Result<(), IpcError> {
        self.sent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(data.to_vec());
        Ok(())
    }

    fn peer_sid(&self) -> Option<String> {
        None
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

/// Runs `run_call_with`; returns (code, stdout, stderr, everything sent to the core).
fn run(args: &[&str]) -> (i32, String, String, Vec<u8>) {
    let sent = Arc::new(Mutex::new(Vec::new()));
    let conn = Recorder {
        closed: AtomicBool::new(false),
        sent: Arc::clone(&sent),
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_call_with(
        &argv(args),
        Box::new(conn),
        Duration::from_millis(300),
        &mut out,
        &mut err,
    );
    let all: Vec<u8> = sent
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .concat();
    (
        code,
        String::from_utf8(out).expect("stdout UTF-8"),
        String::from_utf8(err).expect("stderr UTF-8"),
        all,
    )
}

fn contains(hay: &[u8], needle: &str) -> bool {
    hay.windows(needle.len()).any(|w| w == needle.as_bytes())
}

// ------------------------------------------------------------------ 1: no password in argv

#[test]
fn constants_have_the_agreed_values() {
    assert_eq!(PASSWORD_FILE_FLAG, "--password-file");
    assert_eq!(PASSWORD_KEY, "password");
    assert_eq!(PASSWORD_FILE_MAX, 4096);
}

#[test]
fn password_file_flag_keeps_the_password_out_of_arguments() {
    let f = TempFile::new(PASSWORD.as_bytes(), true);
    let a = argv(&[PASSWORD_FILE_FLAG, &f.arg(), "status", "x=1"]);
    assert!(
        a.iter().all(|s| !s.contains(PASSWORD)),
        "argv has the password"
    );
    let parsed = parse_call(&a).expect("a command line with a password file");
    assert_eq!(parsed.password_file.as_deref(), Some(f.path()));
    assert_eq!(parsed.cmd, "status");
    assert!(parse_call_args(&a).is_some());
    let dbg = format!("{parsed:?}");
    assert!(!dbg.contains(PASSWORD), "Debug shows the password");
    assert!(!dbg.contains(&f.arg()), "Debug shows the file path");
    assert!(dbg.contains("password_file: true"), "Debug: {dbg}");
}

#[test]
fn password_file_flag_works_in_any_order_with_pipe() {
    let a = argv(&["--password-file", "p.txt", "--pipe", "chan", "cmd"]);
    let parsed = parse_call(&a).expect("flags in one order");
    assert_eq!(parsed.pipe, "chan");
    assert!(parsed.password_file.is_some());
    let b = argv(&["--pipe", "chan", "--password-file", "p.txt", "cmd"]);
    let parsed = parse_call(&b).expect("flags in the other order");
    assert_eq!(parsed.pipe, "chan");
    assert!(parsed.password_file.is_some());
}

#[test]
fn password_file_flag_without_a_path_or_command_is_usage() {
    for a in [
        &["--password-file"][..],
        &["--password-file", ""][..],
        &["--password-file", "p.txt"][..],
    ] {
        assert_eq!(
            parse_call(&argv(a)).err(),
            Some(CallArgsError::Usage),
            "{a:?}"
        );
        assert!(parse_call_args(&argv(a)).is_none(), "{a:?}");
    }
}

#[test]
fn password_from_file_reaches_the_core_but_not_the_output() {
    let f = TempFile::new(format!("{PASSWORD}\n").as_bytes(), true);
    let (code, out, err, sent) = run(&[PASSWORD_FILE_FLAG, &f.arg(), "unlock"]);
    // the core never answers: a timeout, but the request was sent with the password in it
    assert_eq!(code, EXIT_FAILED);
    assert!(contains(&sent, PASSWORD), "the request has no password");
    assert!(
        !contains(&sent, &format!("{PASSWORD}\n")),
        "newline not cut"
    );
    assert!(contains(&sent, "\"password\""), "the argument name");
    assert!(!out.contains(PASSWORD) && !err.contains(PASSWORD));
}

// ------------------------------------------------------------ 2: the old argument is refused

#[test]
fn password_argument_is_refused_in_any_form_and_position() {
    let cases: &[&[&str]] = &[
        &["unlock", "password=SYNTHETIC-PASSWORD-237"],
        &["unlock", "Password=SYNTHETIC-PASSWORD-237"],
        &["unlock", "PASSWORD=SYNTHETIC-PASSWORD-237"],
        &["unlock", "pass=SYNTHETIC-PASSWORD-237"],
        &["unlock", "pwd=SYNTHETIC-PASSWORD-237"],
        &["unlock", "passphrase=SYNTHETIC-PASSWORD-237"],
        &["unlock", "old_password=SYNTHETIC-PASSWORD-237"],
        &["unlock", "a=1", "password=SYNTHETIC-PASSWORD-237"],
        &["unlock", "password=SYNTHETIC-PASSWORD-237", "a=1"],
        &["unlock", "a=1", "pwd=SYNTHETIC-PASSWORD-237", "b=2"],
        &[
            "--pipe",
            "chan",
            "unlock",
            "password=SYNTHETIC-PASSWORD-237",
        ],
        &["--password=SYNTHETIC-PASSWORD-237", "unlock"],
        &["--password", "SYNTHETIC-PASSWORD-237", "unlock"],
        &["--pass=SYNTHETIC-PASSWORD-237", "unlock"],
        &["--pwd=SYNTHETIC-PASSWORD-237", "unlock"],
        &["--Password=SYNTHETIC-PASSWORD-237", "unlock"],
        &["unlock", "--password=SYNTHETIC-PASSWORD-237"],
        // next to a bad pair (without `=`) the password refusal still wins
        &["unlock", "bad", "password=SYNTHETIC-PASSWORD-237"],
    ];
    for a in cases {
        let r = parse_call(&argv(a));
        assert_eq!(r.err(), Some(CallArgsError::PasswordInArgs), "case {a:?}");
        assert!(parse_call_args(&argv(a)).is_none(), "case {a:?}");
        let (code, out, err, sent) = run(a);
        assert_eq!(code, EXIT_ARGS, "case {a:?}");
        assert_eq!(code, 2);
        assert_eq!(out, "", "case {a:?}");
        assert_eq!(err.trim_end(), TEXT_ARG, "case {a:?}");
        assert!(sent.is_empty(), "something was sent for {a:?}");
        assert!(!err.contains(PASSWORD), "stderr repeats the password");
    }
}

#[test]
fn passwd_argument_is_refused() {
    let cases: &[&[&str]] = &[
        &["unlock", "passwd=SYNTHETIC-PASSWORD-237"],
        &["unlock", "--passwd=SYNTHETIC-PASSWORD-237"],
    ];
    for a in cases {
        assert_eq!(
            parse_call(&argv(a)).err(),
            Some(CallArgsError::PasswordInArgs),
            "case {a:?}"
        );
        assert!(parse_call_args(&argv(a)).is_none(), "case {a:?}");
        let (code, out, err, sent) = run(a);
        assert_eq!(code, EXIT_ARGS, "case {a:?}");
        assert_eq!(code, 2);
        assert_eq!(out, "", "case {a:?}");
        assert_eq!(err.trim_end(), TEXT_ARG, "case {a:?}");
        assert!(sent.is_empty(), "something was sent for {a:?}");
        assert!(!out.contains(PASSWORD) && !err.contains(PASSWORD));
    }
}

#[test]
fn refusal_text_is_verbatim() {
    assert_eq!(CallArgsError::PasswordInArgs.text(), TEXT_ARG);
    assert_eq!(CallArgsError::PasswordInArgs.to_string(), TEXT_ARG);
}

#[test]
fn refused_argument_wins_over_a_password_file() {
    let f = TempFile::new(PASSWORD.as_bytes(), true);
    let (code, _, err, sent) = run(&[
        PASSWORD_FILE_FLAG,
        &f.arg(),
        "unlock",
        "password=SYNTHETIC-PASSWORD-237",
    ]);
    assert_eq!(code, 2);
    assert_eq!(err.trim_end(), TEXT_ARG);
    assert!(sent.is_empty());
}

#[test]
fn other_keys_are_still_accepted() {
    let a = argv(&["call_me", "user=bob", "n=3", "pipe=x"]);
    let parsed = parse_call(&a).expect("non-password keys");
    assert!(parsed.password_file.is_none());
    assert!(format!("{parsed:?}").contains("password_file: false"));
}

// ------------------------------------------------------------------ 6: is_password_key

#[test]
fn is_password_key_table() {
    for k in [
        "password",
        "PASSWORD",
        "Password",
        "passphrase",
        "PassPhrase",
        "pass",
        "PASS",
        "pwd",
        "Pwd",
        "old_password",
        "password2",
        "my-passphrase-x",
        "passwd",
        "PASSWD",
        "Passwd",
    ] {
        assert!(is_password_key(k), "{k} must be a password key");
    }
    // `pass`, `passwd` and `pwd` match only as the whole name (so `mypasswd` is not a match)
    for k in [
        "user", "cmd", "pipe", "", "name", "bypass", "passive", "pw", "pwds", "pass1", "pwd_x",
        "mypasswd", "passwd1", "passwd_x",
    ] {
        assert!(!is_password_key(k), "{k:?} must not be a password key");
    }
}

// ------------------------------------------------------------------ 3: file with owner rights

#[test]
fn owner_only_file_is_read() {
    let f = TempFile::new(PASSWORD.as_bytes(), true);
    assert_eq!(read_password_file(f.path()), Ok(PASSWORD.to_owned()));
}

#[test]
fn one_final_newline_is_cut() {
    for (raw, want) in [
        (format!("{PASSWORD}\n"), PASSWORD.to_owned()),
        (format!("{PASSWORD}\r\n"), PASSWORD.to_owned()),
        (format!("{PASSWORD}\n\n"), format!("{PASSWORD}\n")),
        (format!("{PASSWORD}\r\n\r\n"), format!("{PASSWORD}\r\n")),
        (format!("{PASSWORD} \n"), format!("{PASSWORD} ")),
        (format!(" {PASSWORD}"), format!(" {PASSWORD}")),
        (format!("{PASSWORD}\r"), format!("{PASSWORD}\r")),
    ] {
        let f = TempFile::new(raw.as_bytes(), true);
        assert_eq!(read_password_file(f.path()), Ok(want), "raw {raw:?}");
    }
}

#[test]
fn non_ascii_password_is_read() {
    let f = TempFile::new("пароль-237-ключ\n".as_bytes(), true);
    assert_eq!(
        read_password_file(f.path()),
        Ok("пароль-237-ключ".to_owned())
    );
}

#[test]
fn size_limits_are_exact() {
    let max = PASSWORD_FILE_MAX as usize;
    let at = TempFile::new("a".repeat(max).as_bytes(), true);
    assert_eq!(read_password_file(at.path()).map(|s| s.len()), Ok(max));
    let at_nl = TempFile::new(format!("{}\n", "a".repeat(max - 1)).as_bytes(), true);
    assert_eq!(
        read_password_file(at_nl.path()).map(|s| s.len()),
        Ok(max - 1)
    );
    let over = TempFile::new("a".repeat(max + 1).as_bytes(), true);
    assert_eq!(
        read_password_file(over.path()),
        Err(PasswordFileError::Format)
    );
    let one = TempFile::new(b"x", true);
    assert_eq!(read_password_file(one.path()), Ok("x".to_owned()));
}

#[test]
fn bad_content_is_format_error() {
    let big = vec![b'a'; PASSWORD_FILE_MAX as usize + 100];
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("only LF", b"\n".to_vec()),
        ("only CRLF", b"\r\n".to_vec()),
        ("too large", big),
        ("not UTF-8", vec![0xff, 0xfe, 0x41]),
        ("cut UTF-8", vec![0xd0]),
    ];
    for (name, content) in cases {
        let f = TempFile::new(&content, true);
        let e = read_password_file(f.path()).expect_err(name);
        assert_eq!(e, PasswordFileError::Format, "{name}");
        assert_eq!(e.text(), TEXT_FORMAT, "{name}");
        assert_eq!(e.to_string(), TEXT_FORMAT, "{name}");
    }
}

#[test]
fn format_errors_give_exit_code_1_and_the_text() {
    let f = TempFile::new(b"", true);
    let (code, out, err, sent) = run(&[PASSWORD_FILE_FLAG, &f.arg(), "unlock"]);
    assert_eq!(code, EXIT_FAILED);
    assert_eq!(code, 1);
    assert_eq!(out, "");
    assert_eq!(err.trim_end(), TEXT_FORMAT);
    assert!(
        sent.is_empty(),
        "the file is read before the channel is used"
    );
}

// ------------------------------------------------------------------ 4: wide rights

/// POSIX only: a file with mode 0644 is made with std. On Windows a wide ACL needs Win32.
#[cfg(unix)]
#[test]
fn wide_rights_file_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    for mode in [0o644, 0o640, 0o604, 0o666, 0o660] {
        let f = TempFile::new(PASSWORD.as_bytes(), false);
        std::fs::set_permissions(f.path(), std::fs::Permissions::from_mode(mode))
            .expect("chmod the temporary file");
        let e = read_password_file(f.path()).expect_err("wide rights");
        assert_eq!(e, PasswordFileError::Rights, "mode {mode:o}");
        assert_eq!(e.text(), TEXT_RIGHTS);
        let (code, out, err, sent) = run(&[PASSWORD_FILE_FLAG, &f.arg(), "unlock"]);
        assert_eq!(code, EXIT_FAILED, "mode {mode:o}");
        assert_eq!(out, "");
        assert_eq!(err.trim_end(), TEXT_RIGHTS);
        assert!(!err.contains(PASSWORD));
        assert!(sent.is_empty());
    }
}

/// Only exactly 0600 is accepted (`mode & 0o777 == 0o600`): 0400 is refused too.
#[cfg(unix)]
#[test]
fn only_exact_0600_is_accepted() {
    use std::os::unix::fs::PermissionsExt;
    for (mode, ok) in [(0o600, true), (0o400, false)] {
        let f = TempFile::new(PASSWORD.as_bytes(), false);
        std::fs::set_permissions(f.path(), std::fs::Permissions::from_mode(mode))
            .expect("chmod the temporary file");
        let want = if ok {
            Ok(PASSWORD.to_owned())
        } else {
            Err(PasswordFileError::Rights)
        };
        assert_eq!(read_password_file(f.path()), want, "{mode:o}");
    }
}

#[test]
fn rights_error_text_is_verbatim() {
    assert_eq!(PasswordFileError::Rights.text(), TEXT_RIGHTS);
    assert_eq!(PasswordFileError::Rights.to_string(), TEXT_RIGHTS);
}

// ------------------------------------------------------------------ 5: missing file

#[test]
fn missing_file_is_read_error_without_path_or_content() {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!(
        "myrtana_missing_237_{}_{n}.txt",
        std::process::id()
    ));
    assert!(!path.exists());
    let e = read_password_file(&path).expect_err("missing file");
    assert_eq!(e, PasswordFileError::Read);
    assert_eq!(e.text(), TEXT_READ);

    let arg = path.to_str().expect("UTF-8 temp path").to_owned();
    let (code, out, err, sent) = run(&[PASSWORD_FILE_FLAG, &arg, "unlock"]);
    assert_eq!(code, EXIT_FAILED);
    assert_eq!(out, "");
    assert_eq!(err.trim_end(), TEXT_READ);
    assert!(!err.contains(&arg), "stderr has the path");
    assert!(!err.contains("myrtana_missing_237"));
    assert!(sent.is_empty());
}

#[test]
fn error_texts_carry_neither_path_nor_content() {
    let f = TempFile::new(&[0xff, b'x'], true);
    let e = read_password_file(f.path()).expect_err("not UTF-8");
    for text in [e.text().to_owned(), format!("{e}"), format!("{e:?}")] {
        assert!(!text.contains("myrtana_password_237"), "path in {text}");
    }
    assert_eq!(format!("{e:?}"), "Format");
}
