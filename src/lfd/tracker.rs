/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

pub struct FailureTracker {
    max_failures: usize,
    window_duration: Duration,
    failures: HashMap<IpAddr, Vec<Instant>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TrackAction {
    /// Failure recorded, count is under threshold (failures, max)
    UnderThreshold(usize, usize),
    /// Threshold reached! IP should be banned (count)
    BanTriggered(usize),
}

impl FailureTracker {
    pub fn new(max_failures: usize, window_duration: Duration) -> Self {
        Self {
            max_failures,
            window_duration,
            failures: HashMap::new(),
        }
    }

    pub const CAPACITY_CLEANUP_THRESHOLD: usize = 1000;

    /// Record a failure for `ip` and determine if ban threshold is reached.
    pub fn record_failure(&mut self, ip: IpAddr) -> TrackAction {
        if self.failures.len() >= Self::CAPACITY_CLEANUP_THRESHOLD {
            self.cleanup_expired();
        }

        let now = Instant::now();
        let cutoff = now.checked_sub(self.window_duration).unwrap_or(now);

        let timestamps = self.failures.entry(ip).or_default();
        // Prune entries outside the sliding window
        timestamps.retain(|&t| t > cutoff);
        timestamps.push(now);

        let count = timestamps.len();
        if count >= self.max_failures {
            // Clear or keep? Clear to reset window after ban trigger
            timestamps.clear();
            TrackAction::BanTriggered(count)
        } else {
            TrackAction::UnderThreshold(count, self.max_failures)
        }
    }

    /// Number of currently tracked unique IP addresses.
    pub fn tracked_count(&self) -> usize {
        self.failures.len()
    }

    /// Periodically purge expired IP entries to keep memory footprint minimal (< 1MB)
    pub fn cleanup_expired(&mut self) {
        let now = Instant::now();
        let cutoff = now.checked_sub(self.window_duration).unwrap_or(now);

        self.failures.retain(|_, timestamps| {
            timestamps.retain(|&t| t > cutoff);
            !timestamps.is_empty()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::str::FromStr;

    #[test]
    fn test_failure_tracker_sliding_window() {
        let mut tracker = FailureTracker::new(3, Duration::from_secs(60));
        let ip = IpAddr::from_str("192.0.2.1").unwrap();

        assert_eq!(
            tracker.record_failure(ip),
            TrackAction::UnderThreshold(1, 3)
        );
        assert_eq!(
            tracker.record_failure(ip),
            TrackAction::UnderThreshold(2, 3)
        );
        assert_eq!(tracker.record_failure(ip), TrackAction::BanTriggered(3));

        // After ban triggered, counter resets
        assert_eq!(
            tracker.record_failure(ip),
            TrackAction::UnderThreshold(1, 3)
        );
    }

    #[test]
    fn test_failure_tracker_cleanup_expired() {
        let mut tracker = FailureTracker::new(3, Duration::from_millis(50));
        let ip1 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));

        tracker.record_failure(ip1);
        tracker.record_failure(ip2);
        assert_eq!(tracker.tracked_count(), 2);

        // Sleep past expiration window
        std::thread::sleep(Duration::from_millis(60));

        tracker.cleanup_expired();
        assert_eq!(tracker.tracked_count(), 0);
    }

    #[test]
    fn test_failure_tracker_capacity_auto_cleanup() {
        let mut tracker = FailureTracker::new(3, Duration::from_millis(20));

        // Insert over threshold with rapid expiration
        for i in 0..1005 {
            let b3 = (i / 256) as u8;
            let b4 = (i % 256) as u8;
            let ip = IpAddr::V4(Ipv4Addr::new(10, 0, b3, b4));
            tracker.record_failure(ip);
        }

        std::thread::sleep(Duration::from_millis(30));

        // Recording one more failure triggers automatic capacity cleanup
        let new_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        tracker.record_failure(new_ip);

        // Expired IPs should have been pruned
        assert!(tracker.tracked_count() < 100);
    }
}
