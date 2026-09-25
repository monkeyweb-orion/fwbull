/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

pub mod parser;
pub mod sync;
pub mod abuseipdb;
pub mod reporter;

pub use parser::FeedParser;
pub use sync::{FeedSyncWorker, ThreatCache, ThreatIntelStatus};
pub use abuseipdb::AbuseIpDbClient;
pub use reporter::AbuseIpDbReporter;


