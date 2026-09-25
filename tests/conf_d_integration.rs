/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use fwbull::config::{FwConfig, PortRange};
use fwbull::firewall::ruleset::RulesetBuilder;
use std::fs;

#[test]
fn test_conf_d_end_to_end_merging_and_ruleset_generation() {
    let test_dir = std::env::temp_dir().join(format!(
        "fwbull_e2e_conf_d_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let conf_d = test_dir.join("conf.d");
    fs::create_dir_all(&conf_d).expect("create test conf.d");

    let base_file = test_dir.join("fwbull.toml");
    fs::write(
        &base_file,
        r#"
        [general]
        testing_mode = false
        log_dropped_packets = true

        [network]
        table_name = "fwbull_modular"

        [ports]
        tcp_in = [22, 80, 443]
        tcp_out = [53, 80, 443]
        "#,
    )
    .expect("write base config");

    fs::write(
        conf_d.join("10-database.toml"),
        r#"
        [ports]
        tcp_in = [5432, 3306]
        "#,
    )
    .expect("write 10-database.toml");

    fs::write(
        conf_d.join("20-monitoring.toml"),
        r#"
        [ports]
        tcp_in = [9100]
        tcp_out = [9090]
        "#,
    )
    .expect("write 20-monitoring.toml");

    fs::write(
        conf_d.join("30-lfd.toml"),
        r#"
        [lfd]
        enabled = true
        max_failures = 3
        temp_ban_secs = 1800
        "#,
    )
    .expect("write 30-lfd.toml");

    let config = FwConfig::load(Some(&base_file), Some(&conf_d)).expect("load modular config");

    // Verify loaded files
    assert_eq!(config.loaded_files.len(), 4);
    assert_eq!(config.conf_d_dir, Some(conf_d.clone()));

    // Verify concatenated and deduplicated ports
    assert!(config.ports.tcp_in.contains(&PortRange::single(22)));
    assert!(config.ports.tcp_in.contains(&PortRange::single(80)));
    assert!(config.ports.tcp_in.contains(&PortRange::single(443)));
    assert!(config.ports.tcp_in.contains(&PortRange::single(5432)));
    assert!(config.ports.tcp_in.contains(&PortRange::single(3306)));
    assert!(config.ports.tcp_in.contains(&PortRange::single(9100)));
    assert_eq!(config.ports.tcp_in.len(), 6);

    assert!(config.ports.tcp_out.contains(&PortRange::single(9090)));

    // Verify strict opt-in behavior:
    // LFD was explicitly declared with enabled = true
    assert!(config.lfd.enabled);
    assert_eq!(config.lfd.max_failures, 3);
    assert_eq!(config.lfd.temp_ban_secs, 1800);

    // Portscan and Containers were NOT declared in any file -> MUST be disabled!
    assert!(!config.portscan.enabled);
    assert!(!config.containers.enabled);
    assert!(!config.synflood.enabled);

    // Verify nftables ruleset compiler output with modular configuration
    let ruleset = RulesetBuilder::build(&config);
    assert!(ruleset.contains("table inet fwbull_modular"));
    assert!(ruleset.contains("5432"));
    assert!(ruleset.contains("3306"));
    assert!(ruleset.contains("9100"));

    // Since portscan and containers are disabled, no portscan log or container forward chains
    assert!(!ruleset.contains("fwbull-scan:"));
    assert!(!ruleset.contains("docker0"));

    let _ = fs::remove_dir_all(&test_dir);
}
