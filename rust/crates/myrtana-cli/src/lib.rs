//! Library of the myrtana-cli crate.

// Task 285 (SEC-13): `unsafe` only in `myrtana-memlock`.
#![forbid(unsafe_code)]

pub mod vectors;

/// `myrtana-cli call`: one command to the core through the local channel (task 236, step 7.5;
/// `core_client.py` + the bounded call of `tools\run_chat_ui.py`).
///
/// ```text
/// myrtana-cli call [--pipe NAME] [--password-file PATH] CMD [KEY=VALUE ...]
/// ```
///
/// `VALUE` is taken as JSON if it parses (`true`, `5`, `[1,2]`, `"text"`), otherwise as a
/// string. The reply of the core is printed as one JSON line on stdout (exit code 0). A core
/// error prints `core error: CODE` (exit code 1); no answer within [`CALL_TIMEOUT_S`] prints
/// [`ERR_CORE_BUSY`] (exit code 1); a channel error prints its text (exit code 1); a usage error
/// prints the usage (exit code 2). Neither the arguments nor the channel name are printed in
/// any error.
///
/// Task 237: a password is never taken from the command line (the arguments of a process are
/// visible to other processes). A password key ([`is_password_key`]) as `KEY=VALUE`, or a
/// `--password...` flag, is refused with [`ERR_PASSWORD_ARG`] (exit code 2). The password is
/// read from the file given by `--password-file PATH` (it goes to the core as the argument
/// [`PASSWORD_KEY`]); the file must be accessible only to the current user (POSIX mode `0600`,
/// Windows: one ACE of the current user, protected DACL; decision of task 215,
/// `myrtana_memlock::acl`), otherwise the call is refused before any channel work (exit code 1).
///
/// [`CALL_TIMEOUT_S`]: myrtana_ipc::CALL_TIMEOUT_S
/// [`ERR_CORE_BUSY`]: myrtana_ipc::ERR_CORE_BUSY
pub mod core_cli {
    use std::io::{Read, Write};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use myrtana_ipc::{ClientError, CoreClient, DEFAULT_PIPE, Json, LocalConnection, Map};
    use zeroize::Zeroizing;

    /// Exit code: success.
    pub const EXIT_OK: i32 = 0;
    /// Exit code: the command failed (core error, channel error, `ERR_CORE_BUSY`).
    pub const EXIT_FAILED: i32 = 1;
    /// Exit code: bad command line.
    pub const EXIT_ARGS: i32 = 2;

    /// The usage text.
    pub const USAGE: &str = "usage: myrtana-cli call [--pipe NAME] CMD [KEY=VALUE ...]";

    /// The flag naming the password file (task 237).
    pub const PASSWORD_FILE_FLAG: &str = "--password-file";

    /// The argument name under which the password of `--password-file` goes to the core.
    pub const PASSWORD_KEY: &str = "password";

    /// The largest accepted password file, in bytes.
    pub const PASSWORD_FILE_MAX: u64 = 4096;

    /// Refusal of a password on the command line (exit code [`EXIT_ARGS`]).
    pub const ERR_PASSWORD_ARG: &str = "refused: a password is not accepted on the command line \
         (it is visible in the process list); put it in a file readable only by the current \
         user and pass --password-file PATH";

    /// The password file is accessible to someone other than the current user (or the rights
    /// cannot be read).
    pub const ERR_PASSWORD_FILE_RIGHTS: &str = "refused: the password file must be accessible \
         only to the current user (POSIX mode 0600, Windows: owner-only ACL)";

    /// The password file cannot be opened or read.
    pub const ERR_PASSWORD_FILE_READ: &str = "the password file cannot be read";

    /// The password file is empty, too large or not UTF-8.
    pub const ERR_PASSWORD_FILE_FORMAT: &str =
        "the password file is empty, larger than 4096 bytes or not UTF-8";

    /// A parsed `call` command line.
    #[derive(Clone, PartialEq)]
    pub struct CallArgs {
        pub pipe: String,
        pub cmd: String,
        pub args: Map,
        /// `--password-file PATH` (task 237); the file is read by [`run_call`].
        pub password_file: Option<PathBuf>,
    }

    impl std::fmt::Debug for CallArgs {
        /// No argument values (they may hold a password), no channel name, no file path.
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("CallArgs")
                .field("cmd", &self.cmd)
                .field("args", &self.args.len())
                .field("password_file", &self.password_file.is_some())
                .finish_non_exhaustive()
        }
    }

    /// Why a `call` command line is refused.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum CallArgsError {
        /// A usage error: [`USAGE`].
        Usage,
        /// A password on the command line: [`ERR_PASSWORD_ARG`].
        PasswordInArgs,
    }

    impl CallArgsError {
        /// The text printed on stderr.
        pub fn text(self) -> &'static str {
            match self {
                Self::Usage => USAGE,
                Self::PasswordInArgs => ERR_PASSWORD_ARG,
            }
        }
    }

    impl std::fmt::Display for CallArgsError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.text())
        }
    }

    impl std::error::Error for CallArgsError {}

    /// `true` if the argument name `key` carries a password: it contains `password` or
    /// `passphrase`, or is `pass` / `passwd` / `pwd` (ASCII case ignored).
    pub fn is_password_key(key: &str) -> bool {
        let k = key.to_ascii_lowercase();
        k.contains("password")
            || k.contains("passphrase")
            || k == "pass"
            || k == "passwd"
            || k == "pwd"
    }

    /// A flag that tries to pass a password itself (`--password`, `--password=X`, `--pass`, ...),
    /// i.e. any `--pass...` flag other than [`PASSWORD_FILE_FLAG`].
    fn is_password_flag(arg: &str) -> bool {
        let a = arg.to_ascii_lowercase();
        a != PASSWORD_FILE_FLAG && (a.starts_with("--pass") || a.starts_with("--pwd"))
    }

    /// Parses the arguments after `call`, with the reason of a refusal.
    ///
    /// Flags `--pipe NAME` and `--password-file PATH` come before `CMD`, in any order, each at
    /// most once. A password on the command line ([`is_password_key`] as `KEY=VALUE`, a
    /// `--password...` flag) gives [`CallArgsError::PasswordInArgs`], wherever it stands.
    pub fn parse_call(argv: &[String]) -> Result<CallArgs, CallArgsError> {
        if argv.iter().any(|a| is_password_flag(a)) {
            return Err(CallArgsError::PasswordInArgs);
        }
        let mut pipe: Option<String> = None;
        let mut password_file: Option<PathBuf> = None;
        let mut rest = argv;
        loop {
            match rest {
                [flag, name, tail @ ..] if flag == "--pipe" && pipe.is_none() => {
                    pipe = Some(name.clone());
                    rest = tail;
                }
                [flag, path, tail @ ..]
                    if flag == PASSWORD_FILE_FLAG && password_file.is_none() =>
                {
                    if path.is_empty() {
                        return Err(CallArgsError::Usage);
                    }
                    password_file = Some(PathBuf::from(path));
                    rest = tail;
                }
                _ => break,
            }
        }
        let (cmd, kvs) = rest.split_first().ok_or(CallArgsError::Usage)?;
        if cmd.is_empty() || cmd.starts_with('-') {
            return Err(CallArgsError::Usage);
        }
        // The password check comes first: a password pair is refused even next to a bad pair.
        if kvs
            .iter()
            .any(|kv| kv.split_once('=').is_some_and(|(k, _)| is_password_key(k)))
        {
            return Err(CallArgsError::PasswordInArgs);
        }
        let mut args = Map::new();
        for kv in kvs {
            let (k, v) = kv.split_once('=').ok_or(CallArgsError::Usage)?;
            if k.is_empty() || k == "cmd" {
                return Err(CallArgsError::Usage);
            }
            let value = Json::parse(v).unwrap_or_else(|| Json::Str(v.to_owned()));
            args.insert(k, value);
        }
        Ok(CallArgs {
            pipe: pipe.unwrap_or_else(|| DEFAULT_PIPE.to_owned()),
            cmd: cmd.clone(),
            args,
            password_file,
        })
    }

    /// Parses the arguments after `call`. `None`: a refused command line (see [`parse_call`]).
    pub fn parse_call_args(argv: &[String]) -> Option<CallArgs> {
        parse_call(argv).ok()
    }

    /// Why the password file is refused. The texts carry neither the path nor the content.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum PasswordFileError {
        /// [`ERR_PASSWORD_FILE_RIGHTS`].
        Rights,
        /// [`ERR_PASSWORD_FILE_READ`].
        Read,
        /// [`ERR_PASSWORD_FILE_FORMAT`].
        Format,
    }

    impl PasswordFileError {
        /// The text printed on stderr.
        pub fn text(self) -> &'static str {
            match self {
                Self::Rights => ERR_PASSWORD_FILE_RIGHTS,
                Self::Read => ERR_PASSWORD_FILE_READ,
                Self::Format => ERR_PASSWORD_FILE_FORMAT,
            }
        }
    }

    impl std::fmt::Display for PasswordFileError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.text())
        }
    }

    impl std::error::Error for PasswordFileError {}

    /// The password of a file accessible only to the current user (task 237).
    ///
    /// The file is opened once and the rights of the opened file are read back before its
    /// content (task 285, SEC-16; POSIX: the mode of the descriptor; Windows:
    /// `myrtana_memlock::acl::is_restricted_to_current_user`): anything else than "only the
    /// current user" is [`PasswordFileError::Rights`]. The content
    /// is UTF-8, 1..=[`PASSWORD_FILE_MAX`] bytes; one final `\n` or `\r\n` is removed (nothing
    /// else is trimmed); an empty password is [`PasswordFileError::Format`].
    ///
    /// The returned `String` is the caller's to erase; `run_call` keeps the password in
    /// `Zeroizing` instead (erased on drop).
    pub fn read_password_file(path: &Path) -> Result<String, PasswordFileError> {
        read_password_file_zeroizing(path).map(|pw| pw.as_str().to_owned())
    }

    /// [`read_password_file`] with every buffer of the password (the bytes read, the text)
    /// erased on drop (`zeroize::Zeroizing`).
    fn read_password_file_zeroizing(path: &Path) -> Result<Zeroizing<String>, PasswordFileError> {
        let file = open_password_file(path)?;
        check_opened_password_file(&file, path)?;
        read_opened_password_file(file)
    }

    /// `FILE_SHARE_READ` (winnt.h): others may only read while the handle is open.
    #[cfg(windows)]
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    /// `FILE_FLAG_OPEN_REPARSE_POINT` (winbase.h): a link is opened itself, not followed.
    #[cfg(windows)]
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    /// Task 285 (SEC-16): the password file is opened ONCE; the rights are checked for the
    /// opened file ([`check_opened_password_file`]) and the same handle is read
    /// ([`read_opened_password_file`]): no window between the check and the open.
    ///
    /// Windows: the handle is opened with `FILE_SHARE_READ` only (while it is open the file
    /// cannot be written, renamed, deleted or replaced, so the path keeps naming this file during
    /// the ACL check) and with `FILE_FLAG_OPEN_REPARSE_POINT` (a symbolic link is not followed;
    /// it is refused by the check). An access refusal of the OS is [`PasswordFileError::Rights`]
    /// (as the former check by path), any other failure [`PasswordFileError::Read`].
    fn open_password_file(path: &Path) -> Result<std::fs::File, PasswordFileError> {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            opts.share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        opts.open(path).map_err(|e| match e.kind() {
            std::io::ErrorKind::PermissionDenied => PasswordFileError::Rights,
            _ => PasswordFileError::Read,
        })
    }

    /// Task 285 (SEC-16): the rights of the OPENED file. Not a regular file (a directory, a
    /// link): [`PasswordFileError::Rights`].
    ///
    /// Unix: the mode is read from the descriptor (`fstat`, `File::metadata`): exactly `0600`;
    /// the path must still name the opened inode (`lstat` device and inode equal): a symbolic
    /// link at the path, or a file put in place of the opened one, is refused.
    /// Windows: the ACL (`myrtana_memlock::acl::is_restricted_to_current_user`) is read by the
    /// path, which the open handle pins (see [`open_password_file`]); no new `unsafe`.
    fn check_opened_password_file(
        file: &std::fs::File,
        path: &Path,
    ) -> Result<(), PasswordFileError> {
        let meta = file.metadata().map_err(|_| PasswordFileError::Read)?;
        if !meta.is_file() {
            return Err(PasswordFileError::Rights);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let at_path = std::fs::symlink_metadata(path).map_err(|_| PasswordFileError::Rights)?;
            if at_path.dev() != meta.dev() || at_path.ino() != meta.ino() {
                return Err(PasswordFileError::Rights);
            }
            if meta.permissions().mode() & 0o777 != 0o600 {
                return Err(PasswordFileError::Rights);
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            match myrtana_memlock::acl::is_restricted_to_current_user(path) {
                Ok(true) => Ok(()),
                Ok(false) => Err(PasswordFileError::Rights),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(PasswordFileError::Read),
                Err(_) => Err(PasswordFileError::Rights),
            }
        }
    }

    /// The content of the opened (and checked) password file.
    fn read_opened_password_file(
        file: std::fs::File,
    ) -> Result<Zeroizing<String>, PasswordFileError> {
        // The whole limit is reserved up front: `read_to_end` never reallocates, so no copy of
        // the content is left behind in a freed buffer.
        let limit = PASSWORD_FILE_MAX + 1;
        let cap = usize::try_from(limit).map_err(|_| PasswordFileError::Format)?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(cap));
        file.take(limit)
            .read_to_end(&mut bytes)
            .map_err(|_| PasswordFileError::Read)?;
        if bytes.len() as u64 > PASSWORD_FILE_MAX {
            return Err(PasswordFileError::Format);
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| PasswordFileError::Format)?;
        let text = text
            .strip_suffix("\r\n")
            .or_else(|| text.strip_suffix('\n'))
            .unwrap_or(text);
        if text.is_empty() {
            return Err(PasswordFileError::Format);
        }
        Ok(Zeroizing::new(text.to_owned()))
    }

    /// Runs one call on `client` (connected) with the bound `timeout`; prints the result.
    pub fn run_on(
        client: &mut CoreClient,
        cmd: &str,
        args: Map,
        timeout: Duration,
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> i32 {
        match client.call_bounded(cmd, args, timeout) {
            Ok(reply) => {
                let _ = writeln!(out, "{}", Json::Obj(reply).write());
                EXIT_OK
            }
            Err(ClientError::Core(e)) => {
                let _ = writeln!(err, "core error: {}", e.code);
                EXIT_FAILED
            }
            Err(e) => {
                // ERR_CORE_BUSY, a channel error or an invalid reply: texts without data.
                let _ = writeln!(err, "{e}");
                EXIT_FAILED
            }
        }
    }

    /// A parsed `call`: channel, command, arguments and the password of `--password-file`.
    ///
    /// The password stays in `Zeroizing` (erased on drop) until it is put into the arguments
    /// right before the request ([`Prepared::into_request`]). No `Debug`: it holds the password.
    struct Prepared {
        pipe: String,
        cmd: String,
        args: Map,
        password: Option<Zeroizing<String>>,
    }

    impl Prepared {
        /// The command and the arguments of the request (with [`PASSWORD_KEY`] if a password
        /// file was given). `self.password` is erased when `self` is dropped here.
        fn into_request(self) -> (String, Map) {
            let mut args = self.args;
            if let Some(pw) = &self.password {
                // The request takes the arguments by value: this copy goes to the channel.
                args.insert(PASSWORD_KEY, Json::Str(pw.as_str().to_owned()));
            }
            (self.cmd, args)
        }
    }

    /// The parsed command line with the password of `--password-file`, or the exit code of a
    /// refusal (its text is written to `err`). No channel work is done here.
    fn prepare(argv: &[String], err: &mut dyn Write) -> Result<Prepared, i32> {
        let a = match parse_call(argv) {
            Ok(a) => a,
            Err(e) => {
                let _ = writeln!(err, "{e}");
                return Err(EXIT_ARGS);
            }
        };
        let password = match &a.password_file {
            Some(path) => match read_password_file_zeroizing(path) {
                Ok(pw) => Some(pw),
                Err(e) => {
                    let _ = writeln!(err, "{e}");
                    return Err(EXIT_FAILED);
                }
            },
            None => None,
        };
        Ok(Prepared {
            pipe: a.pipe,
            cmd: a.cmd,
            args: a.args,
            password,
        })
    }

    /// `myrtana-cli call ...` (`argv`: the arguments after `call`) with the platform channel.
    pub fn run_call(
        argv: &[String],
        timeout: Duration,
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> i32 {
        let mut p = match prepare(argv, err) {
            Ok(p) => p,
            Err(code) => return code,
        };
        let mut client = CoreClient::new(std::mem::take(&mut p.pipe));
        if let Err(e) = client.connect() {
            let _ = writeln!(err, "{e}");
            return EXIT_FAILED;
        }
        let (cmd, args) = p.into_request();
        run_on(&mut client, &cmd, args, timeout, out, err)
    }

    /// [`run_call`] over an already open connection (tests, another transport).
    pub fn run_call_with(
        argv: &[String],
        conn: Box<dyn LocalConnection>,
        timeout: Duration,
        out: &mut dyn Write,
        err: &mut dyn Write,
    ) -> i32 {
        let mut p = match prepare(argv, err) {
            Ok(p) => p,
            Err(code) => return code,
        };
        let mut client = CoreClient::with_connection(std::mem::take(&mut p.pipe), conn);
        let (cmd, args) = p.into_request();
        run_on(&mut client, &cmd, args, timeout, out, err)
    }

    /// Task 285 (SEC-16): a file put in place of the password file after it was opened changes
    /// nothing: the check sees the replacement and refuses, and a replacement after the check is
    /// never read (the descriptor stays on the checked file). Placeholder contents only.
    #[cfg(all(test, target_os = "linux"))]
    mod toctou_285 {
        use super::*;
        use std::os::unix::fs::PermissionsExt;
        use std::path::PathBuf;

        struct Dir(PathBuf);

        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        fn dir(tag: &str) -> Dir {
            let d = std::env::temp_dir()
                .join(format!("myrtana_toctou_285_{tag}_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir(&d).expect("temporary folder");
            Dir(d)
        }

        fn write(path: &Path, content: &str, mode: u32) {
            std::fs::write(path, content).expect("write");
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
        }

        /// The path is swapped between the open and the check: refused, the swapped-in file is
        /// not read.
        #[test]
        fn swap_between_open_and_check_is_refused() {
            let d = dir("a");
            let path = d.0.join("pw.txt");
            let other = d.0.join("other.txt");
            write(&path, "placeholder-original", 0o600);
            write(&other, "placeholder-swapped", 0o600);
            let file = open_password_file(&path).expect("open");
            std::fs::rename(&other, &path).expect("swap");
            assert_eq!(
                check_opened_password_file(&file, &path),
                Err(PasswordFileError::Rights)
            );
            // a wide original swapped for an owner-only file: still refused
            write(&path, "placeholder-wide", 0o644);
            let file = open_password_file(&path).expect("open");
            write(&other, "placeholder-narrow", 0o600);
            std::fs::rename(&other, &path).expect("swap");
            assert_eq!(
                check_opened_password_file(&file, &path),
                Err(PasswordFileError::Rights)
            );
        }

        /// The path is swapped after the check: the descriptor is read, not the new file.
        #[test]
        fn swap_after_check_reads_the_checked_file() {
            let d = dir("b");
            let path = d.0.join("pw.txt");
            let other = d.0.join("other.txt");
            write(&path, "placeholder-original", 0o600);
            write(&other, "placeholder-swapped", 0o644);
            let file = open_password_file(&path).expect("open");
            assert_eq!(check_opened_password_file(&file, &path), Ok(()));
            std::fs::rename(&other, &path).expect("swap");
            let got = read_opened_password_file(file).expect("read");
            assert_eq!(got.as_str(), "placeholder-original");
        }

        /// A symbolic link at the path is refused even when its target is owner-only.
        #[test]
        fn symlink_is_refused() {
            let d = dir("c");
            let target = d.0.join("target.txt");
            let link = d.0.join("link.txt");
            write(&target, "placeholder-target", 0o600);
            std::os::unix::fs::symlink(&target, &link).expect("symlink");
            assert_eq!(read_password_file(&link), Err(PasswordFileError::Rights));
            assert_eq!(
                read_password_file(&target),
                Ok("placeholder-target".to_owned())
            );
        }
    }
}
