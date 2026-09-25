/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

pub mod cloudflare;
pub mod origin;
pub mod reporter;
pub mod state;

pub use cloudflare::CloudflareClient;
pub use origin::CloudflareOriginSyncer;
pub use reporter::CloudflareReporter;
pub use state::{CloudflareEdgeState, EdgeRuleEntry};


