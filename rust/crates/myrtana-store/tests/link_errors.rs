//! Classification of `std::fs::hard_link` errors (`hard_link_failure`).

use std::io::{Error, ErrorKind};

use myrtana_store::{StoreError, hard_link_failure};

/// Unwraps `StoreError::Io`, panics on any other variant.
fn io_of(e: StoreError) -> Error {
    match e {
        StoreError::Io(io) => io,
        other => panic!("expected StoreError::Io, got: {other}"),
    }
}

#[test]
fn permission_denied_kind_is_untouched() {
    let e = io_of(hard_link_failure(Error::from(ErrorKind::PermissionDenied)));
    assert_eq!(e.kind(), ErrorKind::PermissionDenied);
    assert!(!e.to_string().contains("hard links"), "{e}");
    assert_eq!(e.raw_os_error(), None);
}

#[cfg(windows)]
#[test]
fn access_denied_raw_code_is_kept() {
    let e = io_of(hard_link_failure(Error::from_raw_os_error(5)));
    assert!(!e.to_string().contains("hard links"), "{e}");
    assert_eq!(e.raw_os_error(), Some(5));
    assert_eq!(e.kind(), ErrorKind::PermissionDenied);
}

#[cfg(windows)]
#[test]
fn disk_full_raw_code_is_kept() {
    let orig = Error::from_raw_os_error(112);
    let kind = orig.kind();
    let e = io_of(hard_link_failure(orig));
    assert!(!e.to_string().contains("hard links"), "{e}");
    assert_eq!(e.raw_os_error(), Some(112));
    assert_eq!(e.kind(), kind);
}

#[test]
fn storage_full_kind_is_kept() {
    let e = io_of(hard_link_failure(Error::from(ErrorKind::StorageFull)));
    assert!(!e.to_string().contains("hard links"), "{e}");
    assert_eq!(e.kind(), ErrorKind::StorageFull);
}

#[test]
fn not_found_is_not_replaced() {
    let e = io_of(hard_link_failure(Error::from(ErrorKind::NotFound)));
    assert_eq!(e.kind(), ErrorKind::NotFound);
    assert!(!e.to_string().contains("hard links"), "{e}");
}

#[test]
fn unsupported_requires_hard_links() {
    let e = io_of(hard_link_failure(Error::from(ErrorKind::Unsupported)));
    assert_eq!(e.kind(), ErrorKind::Unsupported);
    assert!(e.to_string().contains("requires hard links"), "{e}");
}

#[test]
fn already_exists_maps_to_variant() {
    let e = hard_link_failure(Error::from(ErrorKind::AlreadyExists));
    assert!(matches!(e, StoreError::AlreadyExists));
    assert_eq!(e.to_string(), "storage file already exists");
}

#[cfg(windows)]
#[test]
fn windows_code_1_is_links_unsupported() {
    let e = io_of(hard_link_failure(Error::from_raw_os_error(1)));
    assert!(e.to_string().contains("hard links"), "{e}");
}

#[cfg(windows)]
#[test]
fn windows_code_50_is_links_unsupported() {
    let e = io_of(hard_link_failure(Error::from_raw_os_error(50)));
    assert!(e.to_string().contains("hard links"), "{e}");
}
