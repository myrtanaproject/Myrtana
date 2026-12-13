//! Task 231, step 5.8: the mixed Python <-> Rust loopback run (`myrtana_proto::loopback`).
//!
//! The common specification is `tests/data/proto_231/frames_231.json` / `frames_231.md`. The Python
//! reference journal `tests/data/proto_231/py_run_231.jsonl` is made by
//! `tests/data/proto_231/py_loop_231.py run` (Python <-> Python: the real modules of
//! `myrtana_pub\crypto\v2` over real `KeyStore` files, synthetic data only). One test per scenario
//! (S1-S5) compares, line by line (step by step: `res`, `ev`, the frames with their hashes, the
//! state of both nodes):
//!
//! - Rust <-> Rust against the Python reference, and a second Rust run against the first
//!   (the journal is repeatable);
//! - Rust A with Python B and Python A with Rust B (the mixed runs): the Python node is a child
//!   process (`py_loop_231.py serve`), proxied through [`LoopNode`] ([`PyProxy`] below; nothing in
//!   `loopback.rs` is changed).
//!
//! `python_reference_regenerates` runs the Python driver again and compares the bytes with the
//! committed reference. There is no skip: a missing interpreter, a failing Python driver or any
//! difference fails the test. Locations (nothing personal is written): the interpreter is
//! `MYRTANA_PYTHON` or the `.venv` of the sibling `Myrtana` folder of the workspace; the Python
//! modules are `MYRTANA_V2` or the sibling `myrtana_pub/crypto/v2` (read by the script).

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use myrtana_proto::loopback::{
    LoopError, LoopNode, NodeOp, Outcome, RustNode, Side, Spec, parse_spec, run_scenario, run_steps,
};

const SPEC: &str = include_str!("data/proto_231/frames_231.json");
const REFERENCE: &str = include_str!("data/proto_231/py_run_231.jsonl");

// ------------------------------------------------------------------------------ helpers

/// A scratch folder removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let p = std::env::temp_dir().join(format!(
            "myrtana_mixed_231_{}_{}_{tag}",
            std::process::id(),
            n
        ));
        std::fs::create_dir_all(&p).expect("scratch folder");
        Scratch(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The folder that holds the workspace and its sibling `Myrtana` (no `..` in the path).
fn workspace_parent() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("the workspace has a parent folder")
        .to_path_buf()
}

fn python_exe() -> PathBuf {
    if let Some(p) = std::env::var_os("MYRTANA_PYTHON") {
        return PathBuf::from(p);
    }
    let rel: &[&str] = if cfg!(windows) {
        &[".venv", "Scripts", "python.exe"]
    } else {
        &[".venv", "bin", "python"]
    };
    let mut p = workspace_parent().join("Myrtana");
    for part in rel {
        p = p.join(part);
    }
    assert!(
        p.is_file(),
        "the Python interpreter of the reference is not found (set MYRTANA_PYTHON)"
    );
    p
}

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("data")
        .join("proto_231")
        .join("py_loop_231.py")
}

fn python_command() -> Command {
    let mut c = Command::new(python_exe());
    c.args(["-B", "-I"])
        .arg(script())
        .env("PYTHONDONTWRITEBYTECODE", "1");
    c
}

fn spec() -> Spec {
    parse_spec(SPEC).expect("frames_231.json")
}

const SCENARIOS: [&str; 5] = [
    "S1_intro",
    "S2_exchange",
    "S3_duplicate",
    "S4_lost_ack",
    "S5_restart",
];

/// The lines of the Python reference of one scenario.
fn reference(sc: &str) -> Vec<&'static str> {
    let key = format!("{{\"sc\":\"{sc}\",");
    REFERENCE.lines().filter(|l| l.starts_with(&key)).collect()
}

/// The first difference of two journals, step by step, or `None`.
fn first_difference(what: &str, got: &[String], want: &[&str]) -> Option<String> {
    for (i, (g, w)) in got.iter().zip(want).enumerate() {
        if g != w {
            let at = g
                .bytes()
                .zip(w.bytes())
                .position(|(a, b)| a != b)
                .unwrap_or(g.len().min(w.len()));
            let from = at.saturating_sub(60);
            let cut = |s: &str| {
                s.get(from..(at + 100).min(s.len()))
                    .unwrap_or("")
                    .to_owned()
            };
            let head: String = w.chars().take(90).collect();
            return Some(format!(
                "{what}: line {} differs at byte {at}\n  step: {head}\n  got:  ...{}\n  want: ...{}",
                i + 1,
                cut(g),
                cut(w)
            ));
        }
    }
    (got.len() != want.len()).then(|| {
        format!(
            "{what}: {} lines, the reference has {}",
            got.len(),
            want.len()
        )
    })
}

fn rust_run(sc: &str) -> Vec<String> {
    let dir = Scratch::new("rr");
    let r = run_scenario(&spec(), sc, dir.path()).expect("rust run");
    assert!(
        r.mismatches.is_empty(),
        "{sc}: Rust differs from the `expect` of the spec: {:?}",
        r.mismatches
    );
    r.journal
}

// ------------------------------------------------------------------------------ the proxy

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn unhex(s: &str) -> Result<Vec<u8>, LoopError> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return Err(LoopError("proxy: bad hex".to_owned()));
    }
    (0..s.len() / 2)
        .map(|i| {
            u8::from_str_radix(&s[2 * i..2 * i + 2], 16)
                .map_err(|_| LoopError("proxy: bad hex".to_owned()))
        })
        .collect()
}

fn unhex_text(s: &str) -> Result<String, LoopError> {
    String::from_utf8(unhex(s)?).map_err(|_| LoopError("proxy: not utf-8".to_owned()))
}

/// A Python node (`py_loop_231.py serve`) as a [`LoopNode`] of the Rust driver.
struct PyProxy {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    state: Option<String>,
}

impl PyProxy {
    fn start(side: Side, dir: &Path) -> Self {
        let mut child = python_command()
            .args(["serve", side.name()])
            .arg(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("the Python node does not start");
        let stdin = child.stdin.take();
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        PyProxy {
            child,
            stdin,
            stdout,
            state: None,
        }
    }

    fn ask(&mut self, line: &str) -> Result<Vec<String>, LoopError> {
        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| LoopError("proxy: closed".to_owned()))?;
        stdin
            .write_all(format!("{line}\n").as_bytes())
            .and_then(|()| stdin.flush())
            .map_err(|e| LoopError(format!("proxy write: {e}")))?;
        let mut answer = String::new();
        let n = self
            .stdout
            .read_line(&mut answer)
            .map_err(|e| LoopError(format!("proxy read: {e}")))?;
        if n == 0 {
            return Err(LoopError("proxy: the Python node ended".to_owned()));
        }
        let parts: Vec<String> = answer
            .trim_end_matches(['\n', '\r'])
            .split('\t')
            .map(str::to_owned)
            .collect();
        match parts.first().map(String::as_str) {
            Some("OK") => Ok(parts),
            Some("ERR") => Err(LoopError(format!(
                "Python node: {}",
                parts.get(1).map_or_else(
                    || String::from("?"),
                    |h| unhex_text(h).unwrap_or_else(|_| String::from("?"))
                )
            ))),
            _ => Err(LoopError("proxy: unexpected answer".to_owned())),
        }
    }
}

impl Drop for PyProxy {
    fn drop(&mut self) {
        self.stdin = None;
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl LoopNode for PyProxy {
    fn apply(
        &mut self,
        op: &NodeOp,
        system_time: u64,
        incoming: Option<&[u8]>,
    ) -> Result<Outcome, LoopError> {
        let none = || "-".to_owned();
        let (name, nonce, msg, accept) = match op {
            NodeOp::ReqContact { nonce } => ("REQ_CONTACT", Some(hex(nonce)), None, None),
            NodeOp::Deliver => ("DELIVER", None, None, None),
            NodeOp::AcceptContact { nonce } => ("ACCEPT_CONTACT", Some(hex(nonce)), None, None),
            NodeOp::TofuAnswer { accept } => ("TOFU_ANSWER", None, None, Some(*accept)),
            NodeOp::ConfirmKnown => ("CONFIRM_KNOWN", None, None, None),
            NodeOp::Pin { nonce } => ("PIN", Some(hex(nonce)), None, None),
            NodeOp::Enqueue { msg_id, text } => (
                "ENQUEUE",
                None,
                Some((hex(msg_id), hex(text.as_bytes()))),
                None,
            ),
            NodeOp::Pump => ("PUMP", None, None, None),
            NodeOp::Restart => ("RESTART", None, None, None),
        };
        let (msg_id, text) = msg.unwrap_or_else(|| (none(), none()));
        let line = format!(
            "APPLY\t{name}\t{system_time}\t{}\t{msg_id}\t{text}\t{}\t{}",
            nonce.unwrap_or_else(none),
            accept.map_or_else(none, |a| u8::from(a).to_string()),
            incoming.map_or_else(none, hex)
        );
        let a = self.ask(&line)?;
        let [_, res, ev, out, state] = a.as_slice() else {
            return Err(LoopError("proxy: the answer has a wrong shape".to_owned()));
        };
        let list = |s: &str| -> Vec<String> {
            if s == "-" {
                Vec::new()
            } else {
                s.split(',').map(str::to_owned).collect()
            }
        };
        self.state = Some(unhex_text(state)?);
        Ok(Outcome {
            res: unhex_text(res)?,
            events: list(ev),
            out: list(out)
                .iter()
                .map(|h| unhex(h))
                .collect::<Result<_, _>>()?,
        })
    }

    fn state_json(&mut self) -> Result<String, LoopError> {
        if self.state.is_none() {
            let a = self.ask("STATE")?;
            let h = a
                .get(1)
                .ok_or_else(|| LoopError("proxy: no state".to_owned()))?;
            self.state = Some(unhex_text(h)?);
        }
        self.state
            .clone()
            .ok_or_else(|| LoopError("proxy: no state".to_owned()))
    }
}

/// A mixed run: `rust_side` is the Rust node, the other side is the Python node.
fn mixed_run(sc: &str, rust_side: Side) -> Vec<String> {
    let spec = spec();
    let steps = spec.steps_of(sc).expect("steps");
    let dir = Scratch::new("mx");
    let mut py = PyProxy::start(rust_side.other(), dir.path());
    let mut rs = RustNode::create(spec.node_config(rust_side).expect("config"), dir.path())
        .expect("rust node");
    let r = match rust_side {
        Side::A => run_steps(&spec, sc, &steps, &mut rs, &mut py),
        Side::B => run_steps(&spec, sc, &steps, &mut py, &mut rs),
    }
    .expect("mixed run");
    assert!(
        r.mismatches.is_empty(),
        "{sc}: the mixed run (Rust {}) differs from the `expect` of the spec: {:?}",
        rust_side.name(),
        r.mismatches
    );
    r.journal
}

// ------------------------------------------------------------------------------ the tests

fn check_scenario(sc: &str) {
    let want = reference(sc);
    assert!(!want.is_empty(), "{sc}: no lines in the Python reference");

    let first = rust_run(sc);
    if let Some(d) = first_difference(&format!("{sc}: Rust<->Rust vs Python"), &first, &want) {
        panic!("{d}");
    }
    let second = rust_run(sc);
    assert_eq!(
        first, second,
        "{sc}: the Rust<->Rust journal is not repeatable"
    );

    for rust_side in [Side::A, Side::B] {
        let got = mixed_run(sc, rust_side);
        let what = format!("{sc}: mixed, Rust {} + Python", rust_side.name());
        if let Some(d) = first_difference(&what, &got, &want) {
            panic!("{d}");
        }
    }
}

#[test]
fn s1_intro() {
    check_scenario(SCENARIOS[0]);
}

#[test]
fn s2_exchange() {
    check_scenario(SCENARIOS[1]);
}

#[test]
fn s3_duplicate() {
    check_scenario(SCENARIOS[2]);
}

#[test]
fn s4_lost_ack() {
    check_scenario(SCENARIOS[3]);
}

#[test]
fn s5_restart() {
    check_scenario(SCENARIOS[4]);
}

#[test]
fn reference_covers_every_scenario_of_the_spec() {
    let spec = spec();
    for sc in SCENARIOS {
        let steps = spec.steps_of(sc).expect("steps");
        assert_eq!(reference(sc).len(), steps.len(), "{sc}: reference lines");
    }
    assert_eq!(
        REFERENCE.lines().count(),
        SCENARIOS
            .iter()
            .map(|s| spec.steps_of(s).expect("steps").len())
            .sum::<usize>(),
        "foreign lines in the reference"
    );
}

#[test]
fn python_reference_regenerates() {
    let dir = Scratch::new("py");
    let out = dir.path().join("py_run_231.jsonl");
    let status = python_command()
        .arg("run")
        .arg(&out)
        .status()
        .expect("the Python driver does not start");
    assert!(status.success(), "the Python driver failed: {status}");
    let fresh = std::fs::read(&out).expect("the Python journal");
    assert_eq!(
        fresh,
        REFERENCE.as_bytes(),
        "py_run_231.jsonl is not what the Python driver produces now"
    );
}
