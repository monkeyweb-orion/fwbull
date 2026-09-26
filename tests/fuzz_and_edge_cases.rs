/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

//! Edge-case and Fuzzing integration tests for fwbull core subsystems

use fwbull::config::{CustomRuleConfig, FwConfig, PortRange};
use fwbull::lfd::detector::AuthLogDetector;

#[test]
fn test_fuzz_toml_config_parser() {
    let toxic_inputs = [
        "",
        "   \n\t  ",
        "invalid = = = = syntax",
        "[general]\ntesting_mode = \"not_a_bool\"",
        "[ports]\ntcp_in = [999999999999999999999999999999999]",
        "[ports]\ntcp_in = [-1, -80, \"port\"]",
        "[network]\ntable_name = \"\\0\\0\\0\\x00\\n\\r\"",
        "[lfd]\nmax_failures = -9999",
        "[[random_deep_array_garbage]]\nfoo = { bar = { baz = 123 } }",
        "🔥 = \"emoji_key_test\"",
        &("a = 1\n".repeat(10_000)), // 10k lines of arbitrary toml
    ];

    for input in &toxic_inputs {
        // Must either parse successfully or return Err cleanly without panicking/aborting
        let _ = FwConfig::from_str(input);
    }
}

#[test]
fn test_fuzz_lfd_log_parser_and_redos() {
    let detector = AuthLogDetector::new();

    let malicious_log_lines = [
        // 1. Catastrophic backtracking / ReDoS probe
        format!("Sep 14 12:00:00 server sshd[1234]: Failed password for invalid user {} from 192.0.2.1 port 55555 ssh2", "a".repeat(5000) + "!"),
        // 2. 100KB giant line with control characters & nulls
        format!("Sep 14 12:00:00 server sshd[1234]: {}\0\x1b[31m from 192.0.2.2 port 22", "X".repeat(100_000)),
        // 3. Empty & whitespace-only lines
        "".to_string(),
        "      \t\t\t\n\r  ".to_string(),
        // 4. Broken syslog timestamps & no IP
        "Invalid timestamp string without ip or anything".to_string(),
        // 5. Huge IPv6 spoof line
        format!("Failed password for root from {} port 1234", "ffff:".repeat(200)),
        // 6. Non-ASCII unicode storm
        "Sep 14 12:00:00 server sshd[1234]: Failed password for 🐂🐂🐂 from 198.51.100.1 port 22".to_string(),
    ];

    for line in &malicious_log_lines {
        // Parsing must execute quickly and never panic
        let start = std::time::Instant::now();
        let _ = detector.detect(line);
        let elapsed = start.elapsed();
        assert!(
            elapsed.as_millis() < 500,
            "Log parser ReDoS timeout detected: {:?}",
            elapsed
        );
    }
}

#[test]
fn test_fuzz_custom_lfd_rules() {
    let invalid_regexes = [
        r"[a-z",
        r"(?<=invalid",
        r"*invalid_star",
        r"(((((unclosed",
        r"a{99999999999999999999999}",
    ];

    for reg in &invalid_regexes {
        let rule = CustomRuleConfig {
            name: "toxic_rule".to_string(),
            regex: reg.to_string(),
            ports: vec![PortRange::single(80)],
        };
        // Rule compilation or matching must be handled safely
        let res = AuthLogDetector::from_custom_rules("test", &[], &[rule]);
        assert!(
            res.is_err(),
            "Invalid regex was expected to fail gracefully"
        );
    }
}

#[test]
fn test_all_production_profiles_parse_successfully() {
    let profiles_dir = std::path::Path::new("examples/profiles");
    assert!(
        profiles_dir.exists(),
        "examples/profiles directory must exist"
    );

    let entries =
        std::fs::read_dir(profiles_dir).expect("Failed to read examples/profiles directory");
    let mut profile_count = 0;

    for entry in entries {
        let entry = entry.expect("Valid directory entry");
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("toml") {
            profile_count += 1;
            let config = FwConfig::from_file(&path);
            assert!(
                config.is_ok(),
                "Profile {:?} failed to parse with error: {:?}",
                path,
                config.err()
            );
            let cfg = config.unwrap();
            assert!(
                !cfg.network.table_name.is_empty(),
                "Table name must not be empty in {:?}",
                path
            );
            if path.file_name().and_then(|s| s.to_str())
                == Some("03-kubernetes-docker-container.toml")
            {
                assert!(
                    cfg.containers.enabled,
                    "03-kubernetes-docker-container.toml must explicitly enable containers"
                );
            }
        }
    }

    assert!(
        profile_count >= 8,
        "Expected at least 8 production profiles, found {}",
        profile_count
    );
}
