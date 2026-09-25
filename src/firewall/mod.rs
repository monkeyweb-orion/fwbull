/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

pub mod backend;
pub mod ruleset;
pub mod ipset;
pub mod geoip;

pub use geoip::{CountryZoneMetadata, GeoIpDatabase, GeoIpSyncer, SyncResult};
