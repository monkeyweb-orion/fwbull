/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

pub mod completions;
pub mod csf_importer;
pub mod geoip;
pub mod handlers;
pub mod threat;
#[cfg(feature = "tui")]
pub mod tui;

use clap::{Parser, Subcommand};
use clap_complete::Shell;
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(
    name = "fwbull",
    author = "fwbull team",
    version = "0.1.0",
    about = "High-performance, resource-efficient host firewall for Linux using nftables"
)]
pub struct Cli {
    /// Path to configuration file (default: /etc/fwbull/fwbull.toml or ./fwbull.toml)
    #[arg(short, long, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Path to modular configuration directory (default: conf.d adjacent to config file or /etc/fwbull/conf.d)
    #[arg(short = 'D', long = "conf-dir", value_name = "DIR")]
    pub conf_dir: Option<PathBuf>,

    /// Quick flag to permanently deny an IP (e.g. -d 192.0.2.1 [comment])
    #[arg(short = 'd', long = "deny", value_names = &["IP", "COMMENT"], num_args = 1..=2)]
    pub deny: Option<Vec<String>>,

    /// Quick flag to allow an IP (e.g. -a 192.0.2.1 [comment])
    #[arg(short = 'a', long = "allow", value_names = &["IP", "COMMENT"], num_args = 1..=2)]
    pub allow: Option<Vec<String>>,

    /// Quick flag to temporarily deny an IP (e.g. -t 192.0.2.1 3600 [comment])
    #[arg(short = 't', long = "temp-deny", value_names = &["IP", "SECONDS", "COMMENT"], num_args = 2..=3)]
    pub temp_deny: Option<Vec<String>>,

    /// Quick flag to remove an IP from allow/deny lists (e.g. -r 192.0.2.1)
    #[arg(short = 'r', long = "remove", value_name = "IP")]
    pub remove: Option<String>,

    /// Check status of firewall rules
    #[arg(short = 's', long = "status")]
    pub status: bool,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Start or reload firewall rules
    Start {
        /// Force disable testing mode even if configured in TOML
        #[arg(long)]
        force: bool,
    },
    /// Stop firewall and flush the fwbull table
    Stop,
    /// Restart firewall rules
    Restart,
    /// Display active status and ruleset summary
    Status,
    /// Display active nftables table and ruleset loaded in the Linux kernel
    #[command(alias = "rules", alias = "show")]
    Ruleset {
        /// Format output as structured JSON
        #[arg(short = 'j', long)]
        json: bool,

        /// Filter output to a specific chain (e.g. input, prerouting, forward, output)
        #[arg(short = 'c', long)]
        chain: Option<String>,

        /// Omit packet and byte counters from output
        #[arg(long, alias = "stateless")]
        no_counters: bool,

        /// Preview the generated ruleset from configuration rather than the live kernel table
        #[arg(long)]
        dry_run: bool,
    },
    /// List active elements in allow and deny sets
    List,
    /// Audit listening ports & processes vs firewall rules coverage
    #[command(alias = "check-ports")]
    Audit,
    /// Test and display generated nftables ruleset without applying
    DryRun,
    /// Run as a daemon (monitoring testing mode rollback and timers)
    Daemon,
    /// Generate shell autocompletion scripts (bash, zsh, fish, powershell, elvish)
    Completions {
        /// Target shell to generate completions for
        #[arg(value_enum)]
        shell: Shell,
    },
    /// Import and migrate rules from ConfigServer Security & Firewall (csf.conf)
    ImportCsf {
        /// Path to csf.conf file
        #[arg(value_name = "CSF_CONF_PATH")]
        path: PathBuf,

        /// Preview migration and configuration without writing files
        #[arg(long)]
        dry_run: bool,

        /// Output path for the generated fwbull.toml configuration (default: /etc/fwbull/fwbull.toml)
        #[arg(short, long, value_name = "OUTPUT_FILE")]
        output: Option<PathBuf>,

        /// Automatically import csf.deny, csf.allow and csf.ignore if present in the same directory
        #[arg(long, default_value_t = true)]
        include_lists: bool,
    },
    /// High Availability (HA) and Cluster Mesh management
    Cluster {
        #[command(subcommand)]
        subcommand: ClusterCommands,
    },
    /// GeoIP country zone databases synchronization and status management
    Geoip {
        #[command(subcommand)]
        subcommand: GeoipCommands,
    },
    /// Threat Intelligence feeds, dynamic blocklists, and cache management
    Threat {
        #[command(subcommand)]
        subcommand: ThreatCommands,
    },
    /// Cloudflare Edge WAF sync, multi-zone rules, and Origin Protection management
    Cloudflare {
        #[command(subcommand)]
        subcommand: CloudflareCommands,
    },
    /// Security, traffic, and firewall activity reporting
    Report {
        #[command(subcommand)]
        subcommand: Option<crate::reports::ReportCommands>,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum CloudflareCommands {
    /// Inspect Cloudflare Edge WAF status, configured targets, and persistent state
    Status,
    /// Test connection and verify API token / credentials validity
    Test,
    /// List active edge rules currently persisted and synced
    #[command(alias = "list")]
    ListRules,
    /// Purge all active edge rules created by fwbull and reset state file
    Purge {
        /// Confirm purging without interactive prompt
        #[arg(short = 'y', long)]
        yes: bool,
    },
    /// Force immediate download and reload of Cloudflare Origin Protection IP ranges
    #[command(alias = "sync-origin")]
    UpdateOrigin,
}

#[derive(Subcommand, Debug, Clone)]
pub enum ThreatCommands {
    /// Inspect Threat Intelligence status, configured feeds, and cache state
    Status,
    /// Force immediate synchronization of threat intelligence blocklist feeds
    Sync,
}

#[derive(Subcommand, Debug, Clone)]
pub enum GeoipCommands {
    /// Download and synchronize localized country zone databases
    Update {
        /// Optional specific country ISO codes to download (e.g. -c BR -c US)
        #[arg(short, long, value_name = "COUNTRIES")]
        countries: Option<Vec<String>>,

        /// Automatically reload updated sets into running firewall
        #[arg(long)]
        reload: bool,
    },
    /// Inspect local GeoIP country databases, CIDR counts, and freshness
    Status,
}

#[derive(Subcommand, Debug, Clone)]
pub enum ClusterCommands {
    /// Perform healthcheck for VRRP/keepalived scripts (exits 0 if healthy, 1 if unhealthy)
    Healthcheck {
        /// Quiet mode - suppress human-readable output and only rely on exit code
        #[arg(short, long)]
        quiet: bool,
    },
    /// Notify firewall daemon of HA state transition (master, backup, fault)
    Notify {
        /// HA state (master, backup, fault)
        #[arg(short, long, value_name = "STATE")]
        state: String,
    },
    /// Verify rule parity and configuration checksum against cluster peers
    VerifyParity,
}
