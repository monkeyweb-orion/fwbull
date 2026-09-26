/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

pub struct BanEscalator {
    enabled: bool,
    threshold: usize,
    window: Duration,
    history: HashMap<IpAddr, Vec<Instant>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum EscalationAction {
    /// Temporary ban recorded (count, threshold)
    TempBan(usize, usize),
    /// Escalated to Permanent Ban!
    PermanentBan(usize),
}

impl BanEscalator {
    pub fn new(enabled: bool, threshold: usize, window: Duration) -> Self {
        Self {
            enabled,
            threshold,
            window,
            history: HashMap::new(),
        }
    }

    /// Record a temporary ban and check if it should be escalated to permanent ban
    pub fn record_temp_ban(&mut self, ip: IpAddr) -> EscalationAction {
        if !self.enabled {
            return EscalationAction::TempBan(1, self.threshold);
        }

        let now = Instant::now();
        let cutoff = now.checked_sub(self.window).unwrap_or(now);

        let bans = self.history.entry(ip).or_default();
        bans.retain(|&t| t > cutoff);
        bans.push(now);

        let count = bans.len();
        if count >= self.threshold {
            bans.clear();
            EscalationAction::PermanentBan(count)
        } else {
            EscalationAction::TempBan(count, self.threshold)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn test_ban_escalation() {
        let mut escalator = BanEscalator::new(true, 3, Duration::from_secs(3600));
        let ip = IpAddr::from_str("198.51.100.9").unwrap();

        assert_eq!(
            escalator.record_temp_ban(ip),
            EscalationAction::TempBan(1, 3)
        );
        assert_eq!(
            escalator.record_temp_ban(ip),
            EscalationAction::TempBan(2, 3)
        );
        assert_eq!(
            escalator.record_temp_ban(ip),
            EscalationAction::PermanentBan(3)
        );
    }
}
