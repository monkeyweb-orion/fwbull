/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

pub mod abuseipdb;
pub mod parser;
pub mod reporter;
pub mod sync;

pub use abuseipdb::AbuseIpDbClient;
pub use parser::FeedParser;
pub use reporter::AbuseIpDbReporter;
pub use sync::{
    ipnet_contains, ipnet_overlaps, is_bogon_or_dangerous_subnet, FeedSyncWorker, ThreatCache,
    ThreatIntelStatus, MAX_FEED_BODY_BYTES,
};
