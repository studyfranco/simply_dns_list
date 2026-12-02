//! Single-use signature tracking for `CANONICAL_V1` requests on `/api/*`.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use tokio::time::Instant;
use uuid::Uuid;

const MAX_TRACKED_SIGNATURES: usize = 250_000;

#[derive(PartialEq, Eq, Hash, Debug)]
struct SignatureId {
    key_id: Uuid,
    digest: Vec<u8>,
}

#[derive(Debug)]
struct Ledger {
    seen: HashMap<SignatureId, Instant>,
    last_prune: Instant,
    last_capacity_prune: Option<Instant>,
}

/// Result of attempting to reserve a verified signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayAdmission {
    /// The signature was recorded.
    Accepted,
    /// The signature already has a live entry.
    Duplicate,
    /// All slots are in use.
    Saturated,
    /// The ledger could not be accessed.
    Unavailable,
}

/// Bounded in-memory anti-replay cache preventing reuse of verified `CANONICAL_V1` signatures.
#[derive(Debug)]
pub struct ReplayGuard {
    ledger: Mutex<Ledger>,
    window: Duration,
}

impl ReplayGuard {
    /// Creates a guard retaining signatures for at least one second.
    #[must_use]
    pub fn new(window: Duration) -> Self {
        Self {
            ledger: Mutex::new(Ledger {
                seen: HashMap::new(),
                last_prune: Instant::now(),
                last_capacity_prune: None,
            }),
            window: window.max(Duration::from_secs(1)),
        }
    }

    /// Records `(key_id, digest)` if unseen within the active window and a slot is available.
    #[must_use]
    pub fn check_and_record(&self, key_id: Uuid, digest: &[u8]) -> ReplayAdmission {
        let Ok(mut ledger) = self.ledger.lock() else {
            return ReplayAdmission::Unavailable;
        };
        let now = Instant::now();
        let id = SignatureId {
            key_id,
            digest: digest.to_vec(),
        };
        let is_live = |recorded: &Instant| now.duration_since(*recorded) < self.window;
        if ledger.seen.get(&id).is_some_and(is_live) {
            return ReplayAdmission::Duplicate;
        }

        let at_capacity = ledger.seen.len() >= MAX_TRACKED_SIGNATURES;
        let capacity_due = at_capacity
            && ledger.last_capacity_prune.is_none_or(|last| {
                now.duration_since(last) >= (self.window / 16).min(Duration::from_secs(1))
            });
        if capacity_due || now.duration_since(ledger.last_prune) >= self.window / 4 {
            ledger.seen.retain(|_, recorded| is_live(recorded));
            ledger.last_prune = now;
            if at_capacity {
                ledger.last_capacity_prune = Some(now);
            }
        }
        if ledger.seen.len() >= MAX_TRACKED_SIGNATURES && !ledger.seen.contains_key(&id) {
            return ReplayAdmission::Saturated;
        }

        ledger.seen.insert(id, now);
        ReplayAdmission::Accepted
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_TRACKED_SIGNATURES, ReplayAdmission, ReplayGuard};
    use std::sync::Barrier;
    use std::time::Duration;
    use uuid::Uuid;

    #[tokio::test(start_paused = true)]
    async fn retention_covers_the_last_second_of_large_timestamp_windows() {
        let config = crate::config::RuntimeConfig {
            signature_max_age_seconds: 2_000,
            ..Default::default()
        };
        let guard = ReplayGuard::new(config.signature_replay_window());
        let key_id = Uuid::new_v4();
        let digest = [7u8; 32];
        assert_eq!(
            guard.check_and_record(key_id, &digest),
            ReplayAdmission::Accepted
        );
        tokio::time::advance(Duration::from_millis(4_000_999)).await;
        assert_eq!(
            guard.check_and_record(key_id, &digest),
            ReplayAdmission::Duplicate
        );
        tokio::time::advance(Duration::from_millis(1)).await;
        assert_eq!(
            guard.check_and_record(key_id, &digest),
            ReplayAdmission::Accepted
        );
    }

    #[tokio::test(start_paused = true)]
    async fn saturation_preserves_live_entries_and_recovers_after_expiry()
    -> Result<(), Box<dyn std::error::Error>> {
        let guard = ReplayGuard::new(Duration::from_secs(4));
        let key = Uuid::new_v4();
        for n in 0..MAX_TRACKED_SIGNATURES {
            assert_eq!(
                guard.check_and_record(key, &n.to_le_bytes()),
                ReplayAdmission::Accepted
            );
        }
        let extra = MAX_TRACKED_SIGNATURES.to_le_bytes();
        assert_eq!(
            guard.check_and_record(key, &extra),
            ReplayAdmission::Saturated
        );
        assert_eq!(
            guard.check_and_record(key, &0usize.to_le_bytes()),
            ReplayAdmission::Duplicate
        );
        assert_eq!(
            guard
                .ledger
                .lock()
                .map_err(|_| "replay ledger poisoned")?
                .seen
                .len(),
            MAX_TRACKED_SIGNATURES
        );
        tokio::time::advance(Duration::from_secs(4)).await;
        assert_eq!(
            guard.check_and_record(key, &extra),
            ReplayAdmission::Accepted
        );
        assert_eq!(
            guard
                .ledger
                .lock()
                .map_err(|_| "replay ledger poisoned")?
                .seen
                .len(),
            1
        );
        Ok(())
    }

    #[test]
    fn only_one_thread_can_record_the_same_verified_signature()
    -> Result<(), Box<dyn std::error::Error>> {
        const THREADS: usize = 16;
        let guard = ReplayGuard::new(Duration::from_secs(601));
        let barrier = Barrier::new(THREADS);
        let key = Uuid::new_v4();
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..THREADS)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        guard.check_and_record(key, b"same-signature")
                    })
                })
                .collect();
            let records = workers
                .into_iter()
                .map(|worker| worker.join().map_err(|_| "replay worker panicked"))
                .collect::<Result<Vec<_>, _>>()?;
            assert_eq!(
                records
                    .iter()
                    .filter(|&&result| result == ReplayAdmission::Accepted)
                    .count(),
                1
            );
            assert_eq!(
                records
                    .iter()
                    .filter(|&&result| result == ReplayAdmission::Duplicate)
                    .count(),
                THREADS - 1
            );
            Ok(())
        })
    }
}
