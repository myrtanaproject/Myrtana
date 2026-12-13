//! Stage 3.9: `memlock.py` behaviour (`test_memory_hygiene.MemlockTests`,
//! `test_t132_memory.MemlockTests`) and the order "erase, then unpin" of
//! `storage.KeyStore.close`.
//!
//! Every buffer that is pinned here lies on pages owned only by its test (`own_page`): the tests
//! of this file run in parallel threads, and an unpin removes the pinning from the whole page, so
//! two tests sharing a page would see each other's unpins.

use myrtana_crypto::Key32;
use myrtana_memlock::{LockStatus, Reason, UnlockStatus, lock, unlock};
use std::sync::{Mutex, MutexGuard};
use zeroize::Zeroize;

/// Serializes the tests that pin memory: parallel pins add up against the working-set quota of
/// the process (ERROR_WORKING_SET_QUOTA, 1453) and made `key_is_pinned_erased_then_unpinned` flaky.
static LOCK_GUARD: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    LOCK_GUARD.lock().unwrap_or_else(|e| e.into_inner())
}

/// 64 KiB: a multiple of every page size in use (4 KiB x86-64, 16 KiB Apple silicon).
const WINDOW: usize = 64 * 1024;

/// A `len`-byte slice of `backing` that starts on a 64 KiB boundary, so the pages that hold it
/// belong to `backing` only.
fn own_page(backing: &mut Vec<u8>, len: usize) -> &mut [u8] {
    assert!(len <= WINDOW);
    backing.clear();
    backing.resize(3 * WINDOW, 0);
    let addr = backing.as_ptr() as usize;
    let off = (WINDOW - addr % WINDOW) % WINDOW;
    &mut backing[off..off + len]
}

/// `test_empty_and_bytes`: an empty buffer is not pinned, and the OS is not called. (The `bytes`
/// half of the Python test has no Rust counterpart: an immutable `bytes` object is a type that
/// cannot be erased; in Rust every `&[u8]` is accepted.)
#[test]
fn empty_buffer_is_not_locked() {
    assert_eq!(
        lock(&[]),
        LockStatus::Unlocked {
            reason: Reason::Empty
        }
    );
    assert_eq!(
        unlock(&[]),
        UnlockStatus::NotReleased {
            reason: Reason::Empty
        }
    );
    assert!(!lock(&[]).is_locked());
    assert!(!unlock(&[]).is_released());
}

/// `test_lock_unlock_windows`: a 64-byte buffer is pinned and unpinned without any privilege.
/// On Unix the same assertion holds for `mlock` within `RLIMIT_MEMLOCK` (not run on this
/// machine).
#[test]
fn lock_then_unlock_small_buffer() {
    let _serial = serial();
    let mut backing = Vec::new();
    let buf = own_page(&mut backing, 64);
    assert_eq!(lock(buf), LockStatus::Locked);
    assert_eq!(unlock(buf), UnlockStatus::Released);
}

/// `test_double_unlock` (Windows only in Python too): the second VirtualUnlock of a page that is
/// no longer pinned is refused with ERROR_NOT_LOCKED (158); the refusal is a status, not a panic.
/// (`munlock` of an unpinned page succeeds on Unix, so the scenario does not exist there.)
#[cfg(windows)]
#[test]
fn double_unlock_is_refused_not_failed() {
    let _serial = serial();
    let mut backing = Vec::new();
    let buf = own_page(&mut backing, 64);
    assert!(lock(buf).is_locked());
    assert_eq!(unlock(buf), UnlockStatus::Released);
    assert_eq!(
        unlock(buf),
        UnlockStatus::NotReleased {
            reason: Reason::Os { code: 158 }
        }
    );
}

/// Unpinning a buffer that was never pinned: refused (ERROR_NOT_LOCKED), not failed.
#[cfg(windows)]
#[test]
fn unlock_without_lock_is_refused_not_failed() {
    let _serial = serial();
    let mut backing = Vec::new();
    let buf = own_page(&mut backing, 64);
    assert_eq!(
        unlock(buf),
        UnlockStatus::NotReleased {
            reason: Reason::Os { code: 158 }
        }
    );
}

/// The working-set limit (`memlock.py`: "any failure (working-set limit, ...) gives False; no
/// exception is raised, so the node keeps working"). Without SetProcessWorkingSetSize a process
/// may pin only about its minimum working set (a few hundred KiB by default); 64 MiB is refused
/// with ERROR_WORKING_SET_QUOTA (1453). The buffer stays usable, and a small lock still works.
#[cfg(windows)]
#[test]
fn working_set_quota_refusal_is_a_status_and_the_operation_goes_on() {
    let _serial = serial();
    let mut big = vec![0u8; 64 * 1024 * 1024];
    let status = lock(&big);
    assert_eq!(
        status,
        LockStatus::Unlocked {
            reason: Reason::Os { code: 1453 }
        }
    );
    assert!(!status.is_locked());
    // the operation goes on: the buffer is written, read and erased as usual
    big[0] = 0x5A;
    *big.last_mut().unwrap() = 0xA5;
    assert_eq!((big[0], big[big.len() - 1]), (0x5A, 0xA5));
    big.zeroize();
    assert!(big.is_empty());
    // the refusal did not leave the process unable to pin a small buffer
    let mut backing = Vec::new();
    let small = own_page(&mut backing, 64);
    assert_eq!(lock(small), LockStatus::Locked);
    assert_eq!(unlock(small), UnlockStatus::Released);
}

/// `storage.KeyStore.close` / `contacts_file`: pin, use, erase, then unpin ("the page is never
/// unpinned with the key"). The key lives in `SecretBytes` (myrtana-crypto) on its own page.
#[test]
fn key_is_pinned_erased_then_unpinned() {
    let _serial = serial();
    let mut backing = Vec::new();
    let buf = own_page(&mut backing, 32);
    buf.copy_from_slice(&[0xAB; 32]);
    let status = lock(buf);
    assert_eq!(status, LockStatus::Locked);
    let mut key = Key32::from_slice(buf).unwrap();
    buf.zeroize(); // the staging copy
    assert_eq!(key.expose_secret(), &[0xAB; 32]);
    key.zeroize();
    assert_eq!(key.expose_secret(), &[0u8; 32]);
    assert_eq!(buf, &[0u8; 32][..]);
    assert_eq!(unlock(buf), UnlockStatus::Released);
}

/// `test_lock_false_does_not_break_open`, reduced to what exists in Rust: a refused lock does not
/// stop the use of the key (derivation from it still works and gives the same result).
#[cfg(windows)]
#[test]
fn refused_lock_does_not_stop_key_use() {
    let _serial = serial();
    let big = vec![0x11u8; 64 * 1024 * 1024];
    assert!(!lock(&big).is_locked());
    let kek = Key32::from_slice(&big[..32]).unwrap();
    let mac = myrtana_crypto::keystore::mac_keys(&kek);
    let again = myrtana_crypto::keystore::mac_keys(&Key32::from_array([0x11; 32]));
    assert_eq!(mac.status.expose_secret(), again.status.expose_secret());
    assert_eq!(mac.meta.expose_secret(), again.meta.expose_secret());
}
