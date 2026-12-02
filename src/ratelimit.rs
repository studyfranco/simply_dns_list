//! Bounded pre-lookup admission and independent endpoint-format pull quotas.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Duration;

use tokio::time::Instant;
use uuid::Uuid;

use crate::formats::OutputFormat;

/// Maximum number of buckets per quota.
pub const MAX_TRACKED_IPS: usize = 10_000;

/// Maximum requests stored per scope, independent of the number of tracked scopes.
pub const MAX_REQUESTS_PER_SCOPE: u32 = 1_000;

const MAX_IN_FLIGHT_PROBES: usize = 128;
const BUSY_RETRY: Duration = Duration::from_secs(1);

type EndpointScope = (IpAddr, Uuid, OutputFormat);

/// Bounded sliding-window rate limiter with separate probe and pull capacity.
#[derive(Debug)]
pub struct RateLimiter {
    max_requests: usize,
    window: Duration,
    probes: Mutex<Probes>,
    endpoints: Mutex<Buckets<EndpointScope>>,
}

#[derive(Debug, Default)]
struct Probes {
    rejected: Buckets<IpAddr>,
    pending: HashMap<IpAddr, usize>,
    in_flight: usize,
}

#[derive(Debug)]
struct Buckets<K> {
    hits: HashMap<K, VecDeque<Instant>>,
    order: VecDeque<K>,
}

impl<K> Default for Buckets<K> {
    fn default() -> Self {
        Self {
            hits: HashMap::new(),
            order: VecDeque::new(),
        }
    }
}

impl<K: Copy + Eq + Hash> Buckets<K> {
    fn record(&mut self, key: K, now: Instant) {
        if !self.hits.contains_key(&key) {
            if self.hits.len() >= MAX_TRACKED_IPS
                && let Some(oldest) = self.order.pop_front()
            {
                self.hits.remove(&oldest);
            }
            self.order.push_back(key);
        }
        self.hits.entry(key).or_default().push_back(now);
    }

    fn active(&mut self, key: K, now: Instant, window: Duration) -> (usize, Option<Instant>) {
        self.hits.get_mut(&key).map_or((0, None), |bucket| {
            while bucket
                .front()
                .is_some_and(|hit| now.duration_since(*hit) >= window)
            {
                bucket.pop_front();
            }
            (bucket.len(), bucket.front().copied())
        })
    }
}

pub(crate) struct ProbeAdmission<'a> {
    limiter: &'a RateLimiter,
    ip: IpAddr,
    authorized: bool,
}

impl ProbeAdmission<'_> {
    pub(crate) fn authorize(mut self) {
        self.authorized = true;
    }
}

impl Drop for ProbeAdmission<'_> {
    fn drop(&mut self) {
        if let Ok(mut probes) = self.limiter.probes.lock() {
            probes.in_flight -= 1;
            if let Some(count) = probes.pending.get_mut(&self.ip) {
                *count -= 1;
                if *count == 0 {
                    probes.pending.remove(&self.ip);
                }
            }
            if !self.authorized {
                probes.rejected.record(self.ip, Instant::now());
            }
        }
    }
}

impl RateLimiter {
    /// Creates a limiter allowing `max_requests` per `window_seconds` for each quota.
    #[must_use]
    pub fn new(max_requests: u32, window_seconds: u64) -> Self {
        Self {
            max_requests: usize::try_from(max_requests.clamp(1, MAX_REQUESTS_PER_SCOPE))
                .unwrap_or(15),
            window: Duration::from_secs(window_seconds.max(1)),
            probes: Mutex::default(),
            endpoints: Mutex::default(),
        }
    }

    /// Reserves probe capacity before authentication. Dropping the guard charges the
    /// rejected-probe quota unless the request was authorized.
    pub(crate) fn reserve_probe(&self, ip: IpAddr) -> Result<ProbeAdmission<'_>, Duration> {
        let mut probes = self.probes.lock().map_err(|_| BUSY_RETRY)?;
        let now = Instant::now();
        let (rejected, oldest) = probes.rejected.active(ip, now, self.window);
        if rejected >= self.max_requests {
            return Err(self.remaining(now, oldest));
        }
        let pending = probes.pending.get(&ip).copied().unwrap_or_default();
        if rejected + pending >= self.max_requests || probes.in_flight >= MAX_IN_FLIGHT_PROBES {
            return Err(BUSY_RETRY);
        }
        *probes.pending.entry(ip).or_default() += 1;
        probes.in_flight += 1;
        Ok(ProbeAdmission {
            limiter: self,
            ip,
            authorized: false,
        })
    }

    /// Checks whether `(ip, endpoint_id, format)` is within its burst quota and records the pull.
    ///
    /// # Errors
    /// Returns how long the caller must wait before retrying when the quota is exhausted.
    pub fn check_and_record_endpoint(
        &self,
        ip: IpAddr,
        endpoint_id: Uuid,
        format: OutputFormat,
    ) -> Result<(), Duration> {
        let mut endpoints = self.endpoints.lock().map_err(|_| BUSY_RETRY)?;
        let now = Instant::now();
        let key = (ip, endpoint_id, format);
        let (active, oldest) = endpoints.active(key, now, self.window);
        if active >= self.max_requests {
            return Err(self.remaining(now, oldest));
        }
        endpoints.record(key, now);
        Ok(())
    }

    fn remaining(&self, now: Instant, oldest: Option<Instant>) -> Duration {
        oldest.map_or(BUSY_RETRY, |hit| {
            self.window
                .saturating_sub(now.duration_since(hit))
                .max(BUSY_RETRY)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    #[tokio::test(start_paused = true)]
    async fn reservations_bound_concurrent_and_sequential_probes() -> TestResult {
        let limiter = RateLimiter::new(2, 120);
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let rejected = limiter.reserve_probe(ip).map_err(|_| "first slot")?;
        let admitted = limiter.reserve_probe(ip).map_err(|_| "second slot")?;
        assert!(limiter.reserve_probe(ip).is_err());
        drop(rejected);
        admitted.authorize();
        drop(
            limiter
                .reserve_probe(ip)
                .map_err(|_| "authorized slot was released")?,
        );
        assert_eq!(
            limiter.reserve_probe(ip).err(),
            Some(Duration::from_secs(120))
        );
        tokio::time::advance(Duration::from_secs(120)).await;
        assert!(limiter.reserve_probe(ip).is_ok());
        Ok(())
    }

    #[test]
    fn bounds_global_in_flight_probes_and_both_bucket_stores() -> TestResult {
        let limiter = RateLimiter::new(1, 120);
        let prefix = u128::from(std::net::Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0));
        let ip = |n| IpAddr::V6(std::net::Ipv6Addr::from(prefix + n));
        let permits: Vec<_> = (0..u128::try_from(MAX_IN_FLIGHT_PROBES)?)
            .map(|n| limiter.reserve_probe(ip(n)).map_err(|_| "global slot"))
            .collect::<Result<_, _>>()?;
        assert!(limiter.reserve_probe(ip(200)).is_err());
        drop(permits);
        let blocked = ip(500);
        drop(limiter.reserve_probe(blocked).map_err(|_| "reserve")?);
        let endpoint = Uuid::new_v4();
        for n in 0..50_000 {
            assert!(
                limiter
                    .check_and_record_endpoint(ip(n), endpoint, OutputFormat::ControlD)
                    .is_ok()
            );
        }
        assert!(
            limiter.reserve_probe(blocked).is_err(),
            "endpoint churn cannot evict probe history"
        );
        for n in 1_000..51_000 {
            assert!(limiter.reserve_probe(ip(n)).is_ok());
        }
        assert_eq!(
            limiter
                .probes
                .lock()
                .map_err(|_| "probes")?
                .rejected
                .hits
                .len(),
            MAX_TRACKED_IPS
        );
        assert_eq!(
            limiter
                .endpoints
                .lock()
                .map_err(|_| "endpoints")?
                .hits
                .len(),
            MAX_TRACKED_IPS
        );
        Ok(())
    }

    #[test]
    fn scopes_valid_endpoint_formats_independently_of_other_formats_and_endpoints() -> TestResult {
        let limiter = RateLimiter::new(1, 120);
        let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 25));
        for _ in 0..2 {
            let endpoint = Uuid::new_v4();
            for format in OutputFormat::ALL {
                limiter
                    .reserve_probe(ip)
                    .map_err(|_| "probe slot")?
                    .authorize();
                assert!(
                    limiter
                        .check_and_record_endpoint(ip, endpoint, format)
                        .is_ok()
                );
                assert!(
                    limiter
                        .check_and_record_endpoint(ip, endpoint, format)
                        .is_err()
                );
            }
        }
        Ok(())
    }
}
