//! Fixed-window rate limiter for `/v1/auth/*` (per IP and per email).
//!
//! In-memory only: appropriate for the single-instance self-hosted
//! deployment Phase 1A targets. Windows are aligned to wall-clock minutes.

use std::collections::HashMap;
use std::sync::Mutex;

use time::OffsetDateTime;

use crate::state::lock;

/// Upper bound on tracked keys before stale windows are pruned, so a flood
/// of distinct keys cannot grow memory without bound.
const MAX_TRACKED_KEYS: usize = 100_000;

#[derive(Debug, Default)]
pub(crate) struct RateLimiter {
    /// key -> (window minute, count in that window)
    windows: Mutex<HashMap<String, (i64, u32)>>,
}

impl RateLimiter {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Records one attempt for `key`; returns `true` when it is within
    /// `limit_per_minute`, `false` when the caller must be rejected (429).
    /// A limit of 0 disables limiting.
    pub(crate) fn check(&self, key: &str, limit_per_minute: u32) -> bool {
        self.check_at(
            key,
            limit_per_minute,
            OffsetDateTime::now_utc().unix_timestamp(),
        )
    }

    fn check_at(&self, key: &str, limit_per_minute: u32, now_unix: i64) -> bool {
        if limit_per_minute == 0 {
            return true;
        }
        let window = now_unix.div_euclid(60);
        let mut windows = lock(&self.windows);
        if windows.len() > MAX_TRACKED_KEYS {
            windows.retain(|_, (w, _)| *w == window);
        }
        let entry = windows.entry(key.to_owned()).or_insert((window, 0));
        if entry.0 != window {
            *entry = (window, 0);
        }
        if entry.1 >= limit_per_minute {
            return false;
        }
        entry.1 += 1;
        true
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn enforces_limit_per_key_and_window() {
        let limiter = RateLimiter::new();
        let t0 = 1_700_000_040; // aligned to a minute boundary
        for _ in 0..3 {
            assert!(limiter.check_at("ip:1.2.3.4", 3, t0));
        }
        assert!(!limiter.check_at("ip:1.2.3.4", 3, t0));
        assert!(!limiter.check_at("ip:1.2.3.4", 3, t0 + 59));
        // A different key has its own budget.
        assert!(limiter.check_at("email:a@example.com", 3, t0));
        // The next window resets the budget.
        assert!(limiter.check_at("ip:1.2.3.4", 3, t0 + 60));
    }

    #[test]
    fn zero_limit_disables_limiting() {
        let limiter = RateLimiter::new();
        for _ in 0..100 {
            assert!(limiter.check_at("ip:1.2.3.4", 0, 1_700_000_040));
        }
    }
}
