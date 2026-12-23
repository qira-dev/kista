//! Shared `StorageBackend` conformance suite exercised against local, memory,
//! loopback S3, and mock SFTP adapters.

use crate::StorageBackend;

/// Run the full backend conformance contract against `backend`.
/// Panics with a descriptive message if any contract invariant is violated.
pub fn run_conformance_suite<B: StorageBackend>(backend: &B) {
    let key = "packs/aa/0123456789abcdef";
    let data = b"kista-conformance-payload-0123456789";

    // Traversal rejection
    assert!(backend.put_atomic("../escape", data).is_err());
    assert!(backend.get("/etc/passwd").is_err());
    assert!(backend.exists("a/../b").is_err());

    // Initially absent
    assert!(!backend.exists(key).expect("exists false"));

    // Atomic put + read + len
    backend.put_atomic(key, data).expect("put_atomic");
    assert!(backend.exists(key).expect("exists true"));
    assert_eq!(backend.len(key).expect("len"), data.len() as u64);
    assert_eq!(backend.get(key).expect("get"), data);

    // Range read
    assert_eq!(
        backend.get_range(key, 6, 11).expect("get_range"),
        b"conformance"
    );

    // Prefix listing
    let listed = backend.list("packs/").expect("list packs/");
    assert!(listed.contains(&key.to_string()));

    // Delete
    backend.delete(key).expect("delete");
    assert!(!backend.exists(key).expect("exists after delete"));
}
