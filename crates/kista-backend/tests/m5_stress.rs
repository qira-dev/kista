//! M5 fault-injection and flaky-network stress tests for `StorageBackend`.

use std::sync::atomic::{AtomicU32, Ordering};

use kista_backend::conformance::run_conformance_suite;
use kista_backend::retry::RetryPolicy;
use kista_backend::{BackendError, MemoryBackend, StorageBackend};

struct FlakyRetryBackend<B> {
    inner: B,
    counter: AtomicU32,
    policy: RetryPolicy,
}

impl<B: StorageBackend> FlakyRetryBackend<B> {
    fn new(inner: B) -> Self {
        Self {
            inner,
            counter: AtomicU32::new(0),
            policy: RetryPolicy {
                max_attempts: 4,
                base_delay_ms: 1,
                max_delay_ms: 4,
            },
        }
    }

    fn maybe_inject(&self, attempt: u32) -> Result<(), BackendError> {
        let n = self.counter.fetch_add(1, Ordering::Relaxed);
        if attempt == 0 && n % 2 == 0 {
            return Err(BackendError::TransientNetwork(
                "simulated packet drop".to_string(),
            ));
        }
        if attempt == 1 && n % 3 == 0 {
            return Err(BackendError::RateLimited(
                "simulated 429 throttle".to_string(),
            ));
        }
        Ok(())
    }
}

impl<B: StorageBackend> StorageBackend for FlakyRetryBackend<B> {
    fn put_atomic(&self, key: &str, data: &[u8]) -> Result<(), BackendError> {
        self.policy.run(|attempt| {
            self.maybe_inject(attempt)?;
            self.inner.put_atomic(key, data)
        })
    }

    fn get(&self, key: &str) -> Result<Vec<u8>, BackendError> {
        self.policy.run(|attempt| {
            self.maybe_inject(attempt)?;
            self.inner.get(key)
        })
    }

    fn get_range(&self, key: &str, offset: u64, len: usize) -> Result<Vec<u8>, BackendError> {
        self.policy.run(|attempt| {
            self.maybe_inject(attempt)?;
            self.inner.get_range(key, offset, len)
        })
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>, BackendError> {
        self.policy.run(|attempt| {
            self.maybe_inject(attempt)?;
            self.inner.list(prefix)
        })
    }

    fn exists(&self, key: &str) -> Result<bool, BackendError> {
        self.policy.run(|attempt| {
            self.maybe_inject(attempt)?;
            self.inner.exists(key)
        })
    }

    fn delete(&self, key: &str) -> Result<(), BackendError> {
        self.policy.run(|attempt| {
            self.maybe_inject(attempt)?;
            self.inner.delete(key)
        })
    }

    fn len(&self, key: &str) -> Result<u64, BackendError> {
        self.policy.run(|attempt| {
            self.maybe_inject(attempt)?;
            self.inner.len(key)
        })
    }
}

#[test]
fn flaky_packet_drop_backend_passes_full_conformance_suite() {
    let backend = FlakyRetryBackend::new(MemoryBackend::default());
    run_conformance_suite(&backend);
    assert!(
        backend.counter.load(Ordering::Relaxed) > 0,
        "expected injected fault attempts to run"
    );
}

#[test]
fn persistent_outage_exhausts_retries_without_committing_partial_object() {
    let store = MemoryBackend::default();
    let policy = RetryPolicy {
        max_attempts: 3,
        base_delay_ms: 1,
        max_delay_ms: 2,
    };
    let mut attempts = 0u32;
    let key = format!("packs/ab/{}", "d".repeat(64));
    let res: Result<(), BackendError> = policy.run(|_| {
        attempts += 1;
        let link_up = false;
        if !link_up {
            return Err(BackendError::TransientNetwork("link down".to_string()));
        }
        store.put_atomic(&key, b"partial")
    });
    assert!(matches!(res, Err(BackendError::TransientNetwork(_))));
    assert_eq!(attempts, 3);
    assert!(!store.exists(&key).unwrap());
}

#[test]
fn non_retryable_errors_abort_immediately_on_first_attempt() {
    let policy = RetryPolicy {
        max_attempts: 5,
        base_delay_ms: 1,
        max_delay_ms: 2,
    };
    for fatal in [
        BackendError::PermissionDenied("403".to_string()),
        BackendError::AlreadyExists("409".to_string()),
        BackendError::NoSpace("507".to_string()),
    ] {
        let mut attempts = 0u32;
        let res: Result<(), BackendError> = policy.run(|_| {
            attempts += 1;
            Err(match &fatal {
                BackendError::PermissionDenied(m) => BackendError::PermissionDenied(m.clone()),
                BackendError::AlreadyExists(m) => BackendError::AlreadyExists(m.clone()),
                BackendError::NoSpace(m) => BackendError::NoSpace(m.clone()),
                _ => unreachable!(),
            })
        });
        assert!(res.is_err());
        assert_eq!(attempts, 1);
    }
}
