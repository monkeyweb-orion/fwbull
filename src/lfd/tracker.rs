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

    /// Record a failure for `ip` and determine if ban threshold is reached.
    pub fn record_failure(&mut self, ip: IpAddr) -> TrackAction {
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
    use std::str::FromStr;

    #[test]
    fn test_failure_tracker_sliding_window() {
        let mut tracker = FailureTracker::new(3, Duration::from_secs(60));
        let ip = IpAddr::from_str("192.0.2.1").unwrap();

        assert_eq!(tracker.record_failure(ip), TrackAction::UnderThreshold(1, 3));
        assert_eq!(tracker.record_failure(ip), TrackAction::UnderThreshold(2, 3));
        assert_eq!(tracker.record_failure(ip), TrackAction::BanTriggered(3));

        // After ban triggered, counter resets
        assert_eq!(tracker.record_failure(ip), TrackAction::UnderThreshold(1, 3));
    }
}
