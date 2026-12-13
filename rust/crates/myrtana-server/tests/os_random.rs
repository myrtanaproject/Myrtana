//! Task 234: `OsRandom` fills the buffer from the OS CSPRNG.

use myrtana_proto::epoch_send::EpochRandom;
use myrtana_server::OsRandom;

#[test]
fn os_random_fills_32_bytes_with_fresh_values() {
    let mut rng = OsRandom;
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    rng.fill(&mut a);
    rng.fill(&mut b);
    // The chance of an all-zero or a repeated 32-byte output of a CSPRNG is 2^-256.
    assert_ne!(a, [0u8; 32]);
    assert_ne!(b, [0u8; 32]);
    assert_ne!(a, b);
}

#[test]
fn os_random_fills_empty_buffer() {
    let mut rng = OsRandom;
    rng.fill(&mut []);
}
