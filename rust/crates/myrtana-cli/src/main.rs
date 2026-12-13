// Task 285 (SEC-13): `unsafe` only in `myrtana-memlock`.
#![forbid(unsafe_code)]

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Task 236 (step 7.5): `myrtana-cli call [--pipe NAME] CMD [KEY=VALUE ...]` sends one
    // command to the core through the local channel; any other first argument is the vectors
    // folder, as before. Task 237: a password only via `--password-file PATH` (a file
    // accessible only to the current user), never as an argument.
    if args.first().map(String::as_str) == Some("call") {
        let code = myrtana_cli::core_cli::run_call(
            &args[1..],
            std::time::Duration::from_secs(myrtana_ipc::CALL_TIMEOUT_S),
            &mut std::io::stdout(),
            &mut std::io::stderr(),
        );
        std::process::exit(code);
    }
    let dir = args
        .into_iter()
        .next()
        .unwrap_or_else(|| "vectors".to_string());
    match myrtana_cli::vectors::load_dir(std::path::Path::new(&dir)) {
        Ok(loaded) => println!("vectors OK: {} files verified", loaded.files.len()),
        Err(e) => {
            eprintln!("vectors FAILED: {e}");
            std::process::exit(1);
        }
    }
}
