//! Bounded exponential backoff retry policy with `Retry-After` support.

use std::thread;
use std::time::Duration;

use crate::BackendError;

#[derive(Debug, Clone, Copy)]
pub struct RetryPolicy {
    pub max_attempts: u32,
    pub base_delay_ms: u64,
    pub max_delay_ms: u64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 4,
            base_delay_ms: 200,
            max_delay_ms: 10_000,
        }
    }
}

/// Parse an integer `Retry-After` HTTP header value (seconds) capped to `max_delay_ms`.
pub fn parse_retry_after_ms(header_value: Option<&str>, max_delay_ms: u64) -> Option<u64> {
    let raw = header_value?.trim();
    let secs: u64 = raw.parse().ok()?;
    Some(secs.saturating_mul(1000).min(max_delay_ms))
}

impl RetryPolicy {
    pub fn delay_for_attempt(&self, attempt: u32) -> Duration {
        let shift = attempt.min(10);
        let exp = self.base_delay_ms.saturating_mul(1u64 << shift);
        Duration::from_millis(exp.min(self.max_delay_ms))
    }

    /// Execute `op` retrying only transient network and rate-limit failures.
    pub fn run<T, F>(&self, mut op: F) -> Result<T, BackendError>
    where
        F: FnMut(u32) -> Result<T, BackendError>,
    {
        let attempts = self.max_attempts.max(1);
        let mut last_err = None;
        for attempt in 0..attempts {
            match op(attempt) {
                Ok(v) => return Ok(v),
                Err(e @ BackendError::TransientNetwork(_))
                | Err(e @ BackendError::RateLimited(_)) => {
                    last_err = Some(e);
                    if attempt + 1 < attempts {
                        thread::sleep(self.delay_for_attempt(attempt));
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            BackendError::TransientNetwork("retry attempts exhausted".to_string())
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn retry_after_and_exponential_cap() {
        assert_eq!(parse_retry_after_ms(Some("3"), 10_000), Some(3_000));
        assert_eq!(parse_retry_after_ms(Some("99"), 10_000), Some(10_000));
        assert_eq!(parse_retry_after_ms(Some("not-a-number"), 10_000), None);
        assert_eq!(parse_retry_after_ms(None, 10_000), None);

        let policy = RetryPolicy {
            max_attempts: 3,
            base_delay_ms: 1,
            max_delay_ms: 5,
        };
        let calls = Cell::new(0u32);
        let res = policy.run(|_| {
            let n = calls.get();
            calls.set(n + 1);
            if n < 2 {
                Err(BackendError::TransientNetwork("drop".to_string()))
            } else {
                Ok(42)
            }
        });
        assert_eq!(res.expect("eventually ok"), 42);
        assert_eq!(calls.get(), 3);
    }

    #[test]
    fn does_not_retry_fatal_errors() {
        let policy = RetryPolicy {
            max_attempts: 4,
            base_delay_ms: 1,
            max_delay_ms: 5,
        };
        let calls = Cell::new(0u32);
        let res: Result<(), _> = policy.run(|_| {
            calls.set(calls.get() + 1);
            Err(BackendError::PermissionDenied("403".to_string()))
        });
        assert!(res.is_err());
        assert_eq!(calls.get(), 1);
    }
}
