/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

pub mod aggregator;
pub mod cli;
pub mod mailer;
pub mod renderer;

pub use aggregator::{
    aggregate_report_data, FirewallStats, ReportData, ReportPeriod, SecurityIncidentSummary,
};
pub use cli::{run_report_cli, OutputFormat, ReportCli, ReportCommands};
pub use mailer::{dispatch_report, test_smtp_connection, DispatchResult, ReportStateTracker};
pub use renderer::{render_ansi_terminal, render_html_email, render_plain_text};
