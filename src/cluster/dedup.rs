/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use std::collections::{HashSet, VecDeque};
use std::time::{SystemTime, UNIX_EPOCH};

pub const DEFAULT_DEDUP_CAPACITY: usize = 10_000;
pub const DEFAULT_EXPIRY_SECS: u64 = 600; // 10 minutes

/// Anti-replay and deduplication tracker for cluster messages
#[derive(Debug)]
pub struct MessageDeduplicator {
    seen_ids: HashSet<String>,
    history: VecDeque<(String, u64)>, // (msg_id, seen_timestamp)
    max_capacity: usize,
    expiry_secs: u64,
}

impl Default for MessageDeduplicator {
    fn default() -> Self {
        Self::new(DEFAULT_DEDUP_CAPACITY, DEFAULT_EXPIRY_SECS)
    }
}

impl MessageDeduplicator {
    pub fn new(max_capacity: usize, expiry_secs: u64) -> Self {
        Self {
            seen_ids: HashSet::with_capacity(max_capacity.min(1024)),
            history: VecDeque::with_capacity(max_capacity.min(1024)),
            max_capacity,
            expiry_secs,
        }
    }

    /// Check if msg_id has already been seen. If not seen, record it and return true (unique/new).
    /// If already seen, return false (duplicate/replay).
    pub fn check_and_record(&mut self, msg_id: &str) -> bool {
        self.cleanup_expired();

        if self.seen_ids.contains(msg_id) {
            return false;
        }

        if self.history.len() >= self.max_capacity {
            if let Some((old_id, _)) = self.history.pop_front() {
                self.seen_ids.remove(&old_id);
            }
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        self.seen_ids.insert(msg_id.to_string());
        self.history.push_back((msg_id.to_string(), now));
        true
    }

    fn cleanup_expired(&mut self) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        while let Some((_, ts)) = self.history.front() {
            if now >= *ts && now - *ts > self.expiry_secs {
                if let Some((old_id, _)) = self.history.pop_front() {
                    self.seen_ids.remove(&old_id);
                }
            } else {
                break;
            }
        }
    }

    pub fn len(&self) -> usize {
        self.seen_ids.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen_ids.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_deduplicator_duplicate_rejection() {
        let mut dedup = MessageDeduplicator::new(5, 60);

        assert!(dedup.check_and_record("msg-1"));
        assert!(!dedup.check_and_record("msg-1")); // Duplicate!

        assert!(dedup.check_and_record("msg-2"));
        assert!(dedup.check_and_record("msg-3"));
        assert_eq!(dedup.len(), 3);

        assert!(!dedup.check_and_record("msg-2"));
        assert!(!dedup.check_and_record("msg-3"));
    }

    #[test]
    fn test_deduplicator_capacity_eviction() {
        let mut dedup = MessageDeduplicator::new(2, 60);

        assert!(dedup.check_and_record("id-1"));
        assert!(dedup.check_and_record("id-2"));
        assert!(dedup.check_and_record("id-3")); // Should evict id-1

        assert_eq!(dedup.len(), 2);
        assert!(!dedup.seen_ids.contains("id-1"));
        assert!(dedup.seen_ids.contains("id-2"));
        assert!(dedup.seen_ids.contains("id-3"));
    }
}
