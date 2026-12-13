//! Task 236, step 7.5: `myrtana-cli call [--pipe NAME] CMD [KEY=VALUE ...]`: the parsing of the
//! arguments (`parse_call_args`) and the exit codes (`EXIT_OK` = 0, `EXIT_FAILED` = 1,
//! `EXIT_ARGS` = 2, constants of the reference `py_ipc_236.json`, records `const_013..015` and
//! `busy_000`). A command goes to a `serve` loop over an in-memory connection and over the real
//! channel of the platform; the binary is run for the exit codes of the process. Cross-platform.
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::Duration;

use myrtana_cli::core_cli::{
    EXIT_ARGS, EXIT_FAILED, EXIT_OK, USAGE, parse_call_args, run_call, run_call_with,
};
use myrtana_ipc::{
    CODE_BAD_ARG, CoreError, DEFAULT_PIPE, Dispatcher, ERR_CORE_BUSY, Handler, IpcError, Json,
    LocalConnection, LocalListener, Map, no_args, open_listener, serve, serve_connection,
};

fn argv(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

/// The text of field `b` of a record of the reference file (hex in the file).
fn reference_b(id: &str) -> String {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "..",
        "myrtana-ipc",
        "tests",
        "data",
        "proto_236",
        "py_ipc_236.json",
    ]
    .iter()
    .collect();
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut lines = text.lines();
    let marker = format!("\"id\": \"{id}\",");
    assert!(lines.any(|l| l.trim() == marker), "no record {id}");
    for l in lines {
        if let Some(rest) = l.trim().strip_prefix("\"b\": \"") {
            let hex = rest.trim_end_matches(',').trim_end_matches('"');
            let bytes: Vec<u8> = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
                .collect();
            return String::from_utf8(bytes).expect("UTF-8");
        }
    }
    panic!("record {id} has no field b");
}

// ---------------------------------------------------------------------------- connections

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// An in-memory connection (whole messages over `mpsc`).
struct Mem {
    rx: Mutex<Receiver<Vec<u8>>>,
    tx: Mutex<Option<Sender<Vec<u8>>>>,
    closed: AtomicBool,
}

fn mem_pair() -> (Mem, Mem) {
    let (a_tx, b_rx) = channel();
    let (b_tx, a_rx) = channel();
    let mk = |rx, tx| Mem {
        rx: Mutex::new(rx),
        tx: Mutex::new(Some(tx)),
        closed: AtomicBool::new(false),
    };
    (mk(a_rx, a_tx), mk(b_rx, b_tx))
}

impl LocalConnection for Mem {
    fn recv_bytes(&self) -> Result<Vec<u8>, IpcError> {
        let rx = lock(&self.rx);
        loop {
            if self.closed.load(Ordering::SeqCst) {
                return Err(IpcError::channel("connection closed"));
            }
            match rx.recv_timeout(Duration::from_millis(20)) {
                Ok(v) => return Ok(v),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(IpcError::channel("connection closed"));
                }
            }
        }
    }

    fn send_bytes(&self, data: &[u8]) -> Result<(), IpcError> {
        match &*lock(&self.tx) {
            Some(tx) if !self.closed.load(Ordering::SeqCst) => tx
                .send(data.to_vec())
                .map_err(|_| IpcError::channel("connection closed")),
            _ => Err(IpcError::channel("connection closed")),
        }
    }

    fn peer_sid(&self) -> Option<String> {
        None
    }

    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        lock(&self.tx).take();
    }
}

/// A core that never answers.
struct Silent(AtomicBool);

impl LocalConnection for Silent {
    fn recv_bytes(&self) -> Result<Vec<u8>, IpcError> {
        while !self.0.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(10));
        }
        Err(IpcError::channel("connection closed"))
    }

    fn send_bytes(&self, _data: &[u8]) -> Result<(), IpcError> {
        Ok(())
    }

    fn peer_sid(&self) -> Option<String> {
        None
    }

    fn close(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

fn dispatcher() -> Dispatcher {
    let ping: Handler = Box::new(|_p, a| {
        no_args(&a)?;
        let mut m = Map::new();
        m.insert("pong", Json::Bool(true));
        Ok(m)
    });
    let echo: Handler = Box::new(|_p, a| Ok(a));
    let fail: Handler = Box::new(|_p, _a| Err(CoreError::new("SOME_CODE")));
    Dispatcher::new([
        ("ping".to_owned(), ping),
        ("echo".to_owned(), echo),
        ("fail".to_owned(), fail),
    ])
}

/// Runs `call` over an in-memory core: `(exit code, stdout, stderr)`.
fn run_mem(args: &[&str]) -> (i32, String, String) {
    let (client, server) = mem_pair();
    let serving = std::thread::spawn(move || {
        let conn: Arc<dyn LocalConnection> = Arc::new(server);
        serve_connection(conn, &dispatcher(), None, None)
    });
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_call_with(
        &argv(args),
        Box::new(client),
        Duration::from_secs(10),
        &mut out,
        &mut err,
    );
    // the client connection is dropped with the call: the serving loop ends
    assert_eq!(serving.join().expect("serve thread"), Ok(()));
    (
        code,
        String::from_utf8(out).expect("UTF-8 stdout"),
        String::from_utf8(err).expect("UTF-8 stderr"),
    )
}

static N: AtomicU32 = AtomicU32::new(0);

fn unique_pipe(tag: &str) -> String {
    format!(
        "myrt236-cli-{}-{}-{tag}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    )
}

// ---------------------------------------------------------------------------- constants

#[test]
fn exit_codes_match_the_reference() {
    assert_eq!(EXIT_OK, 0);
    assert_eq!(EXIT_FAILED, 1);
    assert_eq!(EXIT_ARGS, 2);
    assert_eq!(reference_b("const_013"), EXIT_OK.to_string());
    assert_eq!(reference_b("const_014"), EXIT_FAILED.to_string());
    assert_eq!(reference_b("const_015"), EXIT_ARGS.to_string());
    // the default channel name (record const_011)
    assert_eq!(reference_b("const_011"), DEFAULT_PIPE);
}

// ---------------------------------------------------------------------------- parsing

#[test]
fn parse_plain_command_uses_the_default_channel() {
    let a = parse_call_args(&argv(&["ping"])).expect("valid");
    assert_eq!(a.pipe, DEFAULT_PIPE);
    assert_eq!(a.cmd, "ping");
    assert!(a.args.is_empty());
}

#[test]
fn parse_key_value_pairs_as_json_or_text() {
    let a = parse_call_args(&argv(&[
        "--pipe", "mypipe", "cmd", "n=5", "t=text", "b=true", "l=[1,2]", "q=\"s\"", "e=x=y", "z=",
    ]))
    .expect("valid");
    assert_eq!(a.pipe, "mypipe");
    assert_eq!(a.cmd, "cmd");
    assert_eq!(a.args.get("n"), Some(&Json::Int(5)));
    assert_eq!(a.args.get("t"), Some(&Json::from("text")));
    assert_eq!(a.args.get("b"), Some(&Json::Bool(true)));
    assert_eq!(
        a.args.get("l"),
        Some(&Json::Arr(vec![Json::Int(1), Json::Int(2)]))
    );
    assert_eq!(a.args.get("q"), Some(&Json::from("s")));
    assert_eq!(a.args.get("e"), Some(&Json::from("x=y")));
    assert_eq!(a.args.get("z"), Some(&Json::from("")));
    assert_eq!(a.args.len(), 7);
}

#[test]
fn parse_bad_arguments_are_none() {
    let bad: [&[&str]; 9] = [
        &[],
        &["--pipe"],
        &["--pipe", "p"],
        &["-x"],
        &["--help"],
        &[""],
        &["cmd", "novalue"],
        &["cmd", "=v"],
        &["cmd", "cmd=1"],
    ];
    for b in bad {
        assert!(parse_call_args(&argv(b)).is_none(), "{b:?}");
    }
}

#[test]
fn parse_debug_shows_no_values() {
    let a = parse_call_args(&argv(&["--pipe", "chan-name-x", "cmd", "k=value-marker-9"]))
        .expect("valid");
    let text = format!("{a:?}");
    assert!(!text.contains("value-marker-9"), "{text}");
    assert!(!text.contains("chan-name-x"), "{text}");
}

// ---------------------------------------------------------------------------- exit codes

#[test]
fn bad_arguments_exit_with_args_code_and_usage() {
    for a in [
        &[][..],
        &["cmd", "novalue"][..],
        &["--pipe", "p"][..],
        &["-x"][..],
    ] {
        // the connection is not used: the check comes first
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_call_with(
            &argv(a),
            Box::new(Silent(AtomicBool::new(false))),
            Duration::from_millis(100),
            &mut out,
            &mut err,
        );
        assert_eq!(code, EXIT_ARGS, "{a:?}");
        assert_eq!(code, 2);
        assert!(out.is_empty(), "{a:?}");
        assert_eq!(String::from_utf8(err).expect("UTF-8"), format!("{USAGE}\n"));
    }
    // the platform variant gives the same code, without any channel work
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_call(
        &argv(&["a", "b"]),
        Duration::from_millis(100),
        &mut out,
        &mut err,
    );
    assert_eq!(code, EXIT_ARGS);
}

#[test]
fn successful_call_prints_the_reply_and_exits_ok() {
    let (code, out, err) = run_mem(&["ping"]);
    assert_eq!(code, EXIT_OK);
    assert_eq!(code, 0);
    assert_eq!(out, "{\"ok\":true,\"pong\":true}\n");
    assert!(err.is_empty());

    let (code, out, _) = run_mem(&["echo", "n=5", "t=text"]);
    assert_eq!(code, EXIT_OK);
    assert_eq!(out, "{\"ok\":true,\"n\":5,\"t\":\"text\"}\n");
}

#[test]
fn unknown_command_exits_failed() {
    let (code, out, err) = run_mem(&["nosuchcmd"]);
    assert_eq!(code, EXIT_FAILED);
    assert_eq!(code, 1);
    assert!(out.is_empty());
    assert_eq!(err, "core error: UNKNOWN_CMD\n");
}

#[test]
fn core_error_exits_failed_with_the_code_only() {
    let (code, out, err) = run_mem(&["fail"]);
    assert_eq!((code, out.as_str()), (EXIT_FAILED, ""));
    assert_eq!(err, "core error: SOME_CODE\n");
    // BAD_ARG of a handler without parameters; the argument value is not printed
    let (code, _, err) = run_mem(&["ping", "secret_key=value-marker-7"]);
    assert_eq!(code, EXIT_FAILED);
    assert_eq!(err, format!("core error: {CODE_BAD_ARG}\n"));
    assert!(!err.contains("value-marker-7") && !err.contains("secret_key"));
}

#[test]
fn silent_core_exits_failed_with_the_busy_text() {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run_call_with(
        &argv(&["ping"]),
        Box::new(Silent(AtomicBool::new(false))),
        Duration::from_millis(300),
        &mut out,
        &mut err,
    );
    assert_eq!(code, EXIT_FAILED);
    assert!(out.is_empty());
    assert_eq!(
        String::from_utf8(err).expect("UTF-8"),
        format!("{ERR_CORE_BUSY}\n")
    );
}

#[test]
fn call_over_the_real_channel_and_without_a_core() {
    let name = unique_pipe("real");
    let listener: Arc<dyn LocalListener> =
        Arc::from(open_listener(&name, "core").expect("open the channel"));
    let l2 = Arc::clone(&listener);
    let serving = std::thread::spawn(move || serve(l2, &dispatcher(), None, 4));

    let run = |args: &[&str]| {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_call(&argv(args), Duration::from_secs(10), &mut out, &mut err);
        (
            code,
            String::from_utf8(out).expect("UTF-8"),
            String::from_utf8(err).expect("UTF-8"),
        )
    };
    let (code, out, _) = run(&["--pipe", &name, "ping"]);
    assert_eq!(code, EXIT_OK);
    assert_eq!(out, "{\"ok\":true,\"pong\":true}\n");
    let (code, _, err) = run(&["--pipe", &name, "nosuchcmd"]);
    assert_eq!(code, EXIT_FAILED);
    assert_eq!(err, "core error: UNKNOWN_CMD\n");
    listener.close();
    assert_eq!(serving.join().expect("serve thread"), Ok(()));

    // nobody listens: a channel error, exit code 1, no channel name in the text
    let absent = unique_pipe("absent");
    let (code, out, err) = run(&["--pipe", &absent, "ping"]);
    assert_eq!(code, EXIT_FAILED);
    assert!(out.is_empty());
    assert!(err.starts_with("connection to the channel ("), "{err}");
    assert!(!err.contains(&absent), "{err}");
}

#[test]
fn binary_exit_codes() {
    let exe = env!("CARGO_BIN_EXE_myrtana-cli");
    let run = |args: &[&str]| {
        std::process::Command::new(exe)
            .args(args)
            .output()
            .expect("run myrtana-cli")
    };
    // no command: usage, 2
    let o = run(&["call"]);
    assert_eq!(o.status.code(), Some(EXIT_ARGS));
    assert_eq!(String::from_utf8_lossy(&o.stderr), format!("{USAGE}\n"));
    // a bad pair: 2
    assert_eq!(
        run(&["call", "ping", "novalue"]).status.code(),
        Some(EXIT_ARGS)
    );
    // a valid command, nobody listens: 1
    let absent = unique_pipe("bin");
    let o = run(&["call", "--pipe", &absent, "ping"]);
    assert_eq!(o.status.code(), Some(EXIT_FAILED));
    assert!(o.stdout.is_empty());
}
