/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

pub mod proc;
pub mod analyzer;
pub mod dirwatch;
pub mod procwatch;

pub use dirwatch::Dirwatcher;
pub use procwatch::ProcessWatchdog;
