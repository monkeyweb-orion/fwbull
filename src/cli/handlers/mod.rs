/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

pub mod cloudflare;
pub mod cluster;
pub mod lifecycle;
pub mod status;

pub use cloudflare::handle_cloudflare_command;
pub use cluster::handle_cluster_command;
pub use lifecycle::{restart_firewall, start_firewall, stop_firewall};
pub use status::display_status;
