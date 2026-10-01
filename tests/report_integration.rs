/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use fwbull::reports::{run_report_cli, OutputFormat, ReportCli, ReportCommands};
use std::fs;

#[tokio::test]
async fn test_report_cli_preview_formats() {
    let test_dir = std::env::temp_dir().join(format!(
        "fwbull_report_test_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&test_dir).expect("create test dir");
    let config_path = test_dir.join("fwbull.toml");

    fs::write(
        &config_path,
        r#"
        [reports]
        enabled = true
        delivery = "smtp"

        [reports.smtp]
        host = "smtp.mock.local"
        port = 587
        username = "sec"
        password = "testpassword"
        from = "fwbull <fwbull@mock.local>"

        [reports.daily]
        enabled = true
        recipients = [
            { name = "Ops", email = "ops@mock.local" }
        ]
        "#,
    )
    .expect("write test config");

    // 1. Preview to HTML file
    let html_out = test_dir.join("daily_report.html");
    let cli = ReportCli {
        config: Some(config_path.clone()),
        conf_dir: None,
        command: Some(ReportCommands::Preview {
            period: "daily".to_string(),
            format: OutputFormat::Html,
            output: Some(html_out.clone()),
        }),
    };
    run_report_cli(cli).await.expect("preview html should succeed");
    assert!(html_out.exists());
    let html_content = fs::read_to_string(&html_out).unwrap();
    assert!(html_content.contains("<!DOCTYPE html>"));
    assert!(html_content.contains("fwbull Firewall"));

    // 2. Preview to JSON file
    let json_out = test_dir.join("daily_report.json");
    let cli_json = ReportCli {
        config: Some(config_path.clone()),
        conf_dir: None,
        command: Some(ReportCommands::Preview {
            period: "daily".to_string(),
            format: OutputFormat::Json,
            output: Some(json_out.clone()),
        }),
    };
    run_report_cli(cli_json).await.expect("preview json should succeed");
    assert!(json_out.exists());
    let json_content = fs::read_to_string(&json_out).unwrap();
    assert!(json_content.contains("\"period\": \"daily\""));

    // 3. Send with dry-run
    let cli_send = ReportCli {
        config: Some(config_path.clone()),
        conf_dir: None,
        command: Some(ReportCommands::Send {
            period: "daily".to_string(),
            to: Some("custom@mock.local".to_string()),
            dry_run: true,
            force: true,
        }),
    };
    run_report_cli(cli_send).await.expect("dry-run send should succeed");

    // 4. Dispatch with dry-run
    let cli_dispatch = ReportCli {
        config: Some(config_path.clone()),
        conf_dir: None,
        command: Some(ReportCommands::Dispatch {
            period: "daily".to_string(),
            force: true,
            dry_run: true,
        }),
    };
    run_report_cli(cli_dispatch).await.expect("dry-run dispatch should succeed");

    // 5. Status
    let cli_status = ReportCli {
        config: Some(config_path),
        conf_dir: None,
        command: Some(ReportCommands::Status),
    };
    run_report_cli(cli_status).await.expect("status should succeed");

    let _ = fs::remove_dir_all(&test_dir);
}
