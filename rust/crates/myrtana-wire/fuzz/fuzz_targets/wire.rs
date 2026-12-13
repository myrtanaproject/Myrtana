//! Fuzz target `wire`: every parser on the same input. Any `Err(ParseError)` is expected; a panic,
//! a hang (libFuzzer `-timeout`) or an out-of-memory (`-rss_limit_mb`) is a finding.
#![no_main]

use libfuzzer_sys::fuzz_target;
use myrtana_wire::wire;

fuzz_target!(|data: &[u8]| {
    let _ = wire::parse_req_bundle(data);
    let _ = wire::parse_res_bundle(data);
    let _ = wire::parse_ack_bundle(data);
    let _ = wire::parse_req_contact(data);
    let _ = wire::parse_res_contact(data);
    let _ = wire::parse_error(data);
    let _ = wire::parse_envelope(data);
});
