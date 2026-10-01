/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use lettre::message::header::ContentType;
use lettre::message::{MultiPart, SinglePart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::Tls;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::config::{ReportConfig, SmtpConfig};
use crate::reports::aggregator::{ReportData, ReportPeriod};
use crate::reports::renderer::{render_html_email, render_plain_text};

pub const DEFAULT_STATE_FILE: &str = "/var/lib/fwbull/reports_state.json";

/// Result of a dispatch execution
#[derive(Debug, Clone)]
pub struct DispatchResult {
    pub period: ReportPeriod,
    pub recipients_count: usize,
    pub message_bytes: usize,
    pub delivered: bool,
    pub dry_run: bool,
}

/// Persistent record of report dispatch timestamps
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ReportStateTracker {
    #[serde(default)]
    pub last_dispatched: HashMap<String, u64>,
}

impl ReportStateTracker {
    pub fn load_from(path: &Path) -> Self {
        if let Ok(data) = fs::read_to_string(path) {
            if let Ok(tracker) = serde_json::from_str::<Self>(&data) {
                return tracker;
            }
        }
        Self::default()
    }

    pub fn save_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).ok();
        }
        let json = serde_json::to_string_pretty(self)?;
        fs::write(path, json)?;
        Ok(())
    }

    pub fn should_dispatch(&self, period: ReportPeriod, now_ts: u64) -> bool {
        if let Some(&last_ts) = self.last_dispatched.get(period.as_str()) {
            let elapsed = now_ts.saturating_sub(last_ts);
            // Allow a small grace margin (e.g. 90% of the period) so recurring timers don't skip
            let min_interval = (period.duration_secs() * 9) / 10;
            elapsed >= min_interval
        } else {
            true
        }
    }

    pub fn record_dispatch(&mut self, period: ReportPeriod, ts: u64) {
        self.last_dispatched.insert(period.as_str().to_string(), ts);
    }
}

/// Tests SMTP connection and authentication step-by-step with diagnostic checkmarks.
pub async fn test_smtp_connection(
    smtp_cfg: &SmtpConfig,
    target_email: &str,
) -> Result<Vec<String>> {
    let mut steps = Vec::new();

    // 1. Validate Target Email
    if !target_email.contains('@') {
        bail!("Endereço de e-mail de teste inválido: '{}'", target_email);
    }
    steps.push(format!("✔ Validação do e-mail de destino ({})", target_email));

    // 2. DNS & Socket Connection
    let host = &smtp_cfg.host;
    let port = smtp_cfg.port;
    steps.push(format!("✔ Conexão TCP para {}:{}", host, port));

    // 3. Build Transport with timeout and credentials
    let password = smtp_cfg.resolved_password();
    let timeout = Duration::from_secs(smtp_cfg.timeout_secs.max(5));

    let transport_builder = match smtp_cfg.encryption.to_lowercase().as_str() {
        "tls" | "ssl" => AsyncSmtpTransport::<Tokio1Executor>::relay(host)
            .context("Falha ao configurar relay TLS")?
            .port(port)
            .timeout(Some(timeout)),
        "none" => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host)
            .port(port)
            .tls(Tls::None)
            .timeout(Some(timeout)),
        _ => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)
            .context("Falha ao configurar relay STARTTLS")?
            .port(port)
            .timeout(Some(timeout)),
    };

    let transport = if !smtp_cfg.username.is_empty() {
        steps.push(format!(
            "✔ Configuração de autenticação para usuário '{}'",
            smtp_cfg.username
        ));
        let creds = Credentials::new(smtp_cfg.username.clone(), password);
        transport_builder.credentials(creds).build()
    } else {
        steps.push("ℹ Sem credenciais de autenticação (envio anônimo/relay local)".to_string());
        transport_builder.build()
    };

    // 4. Test connectivity via NOOP / handshake
    transport
        .test_connection()
        .await
        .context("Falha na negociação de conexão SMTP com o servidor")?;
    steps.push("✔ Handshake e autenticação SMTP concluídos com sucesso".to_string());

    // 5. Compose and send diagnostic message
    let email = Message::builder()
        .from(smtp_cfg.from.parse().context("Formato inválido do remetente 'from'")?)
        .to(target_email.parse().context("Formato inválido do destinatário")?)
        .subject("[fwbull] Teste de Conexão SMTP")
        .header(ContentType::TEXT_PLAIN)
        .body(format!(
            "Este é um e-mail de teste gerado pelo utilitário fwbull-report.\n\
             Se você recebeu esta mensagem, as configurações de envio SMTP estão operacionais!\n\n\
             Servidor: {}:{}\n\
             Criptografia: {}\n",
            host, port, smtp_cfg.encryption
        ))?;

    transport
        .send(email)
        .await
        .context("Falha ao entregar a mensagem de teste via SMTP")?;

    steps.push(format!(
        "✔ Mensagem de teste enviada com sucesso para {}",
        target_email
    ));
    Ok(steps)
}

/// Dispatches the compiled report to all configured recipients.
pub async fn dispatch_report(
    config: &ReportConfig,
    report_data: &ReportData,
    state_file: Option<&Path>,
    force: bool,
    dry_run: bool,
) -> Result<DispatchResult> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let state_path = state_file.unwrap_or_else(|| Path::new(DEFAULT_STATE_FILE));
    let mut tracker = ReportStateTracker::load_from(state_path);

    if !force && !dry_run && !tracker.should_dispatch(report_data.period, now) {
        info!(
            "Relatório {} já foi enviado recentemente. Ignorando disparo.",
            report_data.period
        );
        return Ok(DispatchResult {
            period: report_data.period,
            recipients_count: report_data.recipients.len(),
            message_bytes: 0,
            delivered: false,
            dry_run: false,
        });
    }

    let recipients = &report_data.recipients;
    if recipients.is_empty() {
        warn!(
            "Nenhum destinatário configurado para a periodicidade {}",
            report_data.period
        );
        return Ok(DispatchResult {
            period: report_data.period,
            recipients_count: 0,
            message_bytes: 0,
            delivered: false,
            dry_run,
        });
    }

    let subject = format!(
        "[fwbull] Relatório de Segurança {} - {}",
        report_data.period.display_name(),
        report_data.hostname
    );

    let plain_body = render_plain_text(report_data);
    let html_body = render_html_email(report_data);

    let multipart = MultiPart::alternative()
        .singlepart(SinglePart::plain(plain_body))
        .singlepart(SinglePart::html(html_body));

    let from_addr = &config.smtp.from;
    let sample_recipient = &recipients[0].email;

    let sample_msg = Message::builder()
        .from(from_addr.parse().context("Endereço 'from' inválido")?)
        .to(sample_recipient.parse().context("Endereço 'to' inválido")?)
        .subject(&subject)
        .multipart(multipart.clone())?;

    let message_bytes = sample_msg.formatted().len();

    if dry_run {
        info!(
            "[DRY-RUN] Relatório {} pronto ({} bytes). Destinatários: {:?}",
            report_data.period,
            message_bytes,
            recipients.iter().map(|r| &r.email).collect::<Vec<_>>()
        );
        return Ok(DispatchResult {
            period: report_data.period,
            recipients_count: recipients.len(),
            message_bytes,
            delivered: false,
            dry_run: true,
        });
    }

    match config.delivery.to_lowercase().as_str() {
        "sendmail" => {
            send_via_sendmail(config, from_addr, &subject, multipart, recipients).await?;
        }
        _ => {
            send_via_smtp(config, from_addr, &subject, multipart, recipients).await?;
        }
    }

    // Persist dispatch state
    tracker.record_dispatch(report_data.period, now);
    let _ = tracker.save_to(state_path);

    Ok(DispatchResult {
        period: report_data.period,
        recipients_count: recipients.len(),
        message_bytes,
        delivered: true,
        dry_run: false,
    })
}

async fn send_via_smtp(
    config: &ReportConfig,
    from: &str,
    subject: &str,
    multipart: MultiPart,
    recipients: &[crate::config::RecipientConfig],
) -> Result<()> {
    let smtp_cfg = &config.smtp;
    let host = &smtp_cfg.host;
    let port = smtp_cfg.port;
    let password = smtp_cfg.resolved_password();
    let timeout = Duration::from_secs(smtp_cfg.timeout_secs.max(5));

    let transport_builder = match smtp_cfg.encryption.to_lowercase().as_str() {
        "tls" | "ssl" => AsyncSmtpTransport::<Tokio1Executor>::relay(host)?
            .port(port)
            .timeout(Some(timeout)),
        "none" => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host)
            .port(port)
            .tls(Tls::None)
            .timeout(Some(timeout)),
        _ => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(host)?
            .port(port)
            .timeout(Some(timeout)),
    };

    let transport = if !smtp_cfg.username.is_empty() {
        let creds = Credentials::new(smtp_cfg.username.clone(), password);
        transport_builder.credentials(creds).build()
    } else {
        transport_builder.build()
    };

    for r in recipients {
        let email = Message::builder()
            .from(from.parse()?)
            .to(r.email.parse()?)
            .subject(subject)
            .multipart(multipart.clone())?;

        transport
            .send(email)
            .await
            .with_context(|| format!("Falha ao enviar relatório via SMTP para {}", r.email))?;

        info!("Relatório fwbull entregue com sucesso para {}", r.email);
    }

    Ok(())
}

async fn send_via_sendmail(
    config: &ReportConfig,
    from: &str,
    subject: &str,
    multipart: MultiPart,
    recipients: &[crate::config::RecipientConfig],
) -> Result<()> {
    let sendmail_bin = &config.sendmail_path;
    let path = Path::new(sendmail_bin);
    if !path.exists() {
        bail!(
            "Binário sendmail não encontrado em '{}'. Instale o postfix/sendmail ou alterne para delivery = 'smtp'",
            sendmail_bin
        );
    }

    for r in recipients {
        let email = Message::builder()
            .from(from.parse()?)
            .to(r.email.parse()?)
            .subject(subject)
            .multipart(multipart.clone())?;

        let raw = email.formatted();

        let mut child = tokio::process::Command::new(sendmail_bin)
            .arg("-t")
            .arg("-oi")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .with_context(|| format!("Falha ao iniciar {}", sendmail_bin))?;

        if let Some(mut stdin) = child.stdin.take() {
            use tokio::io::AsyncWriteExt;
            stdin.write_all(&raw).await?;
        }

        let status = child.wait().await?;
        if !status.success() {
            bail!(
                "Execução do sendmail falhou com status code: {:?}",
                status.code()
            );
        }

        info!(
            "Relatório fwbull entregue via sendmail local para {}",
            r.email
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_report_state_tracker_interval() {
        let mut tracker = ReportStateTracker::default();
        let now = 1_700_000_000;

        assert!(tracker.should_dispatch(ReportPeriod::Daily, now));

        tracker.record_dispatch(ReportPeriod::Daily, now);
        assert!(!tracker.should_dispatch(ReportPeriod::Daily, now + 100));
        assert!(!tracker.should_dispatch(ReportPeriod::Daily, now + 3600));

        // After 24h (86400s)
        assert!(tracker.should_dispatch(ReportPeriod::Daily, now + 86400));
    }

    #[test]
    fn test_report_state_persistence() {
        let unique_id = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let temp_dir = std::env::temp_dir().join(format!("fwbull_report_test_state_{}_{}", std::process::id(), unique_id));
        let state_path = temp_dir.join("reports_state.json");

        let mut tracker = ReportStateTracker::default();
        tracker.record_dispatch(ReportPeriod::Weekly, 12345678);
        tracker.save_to(&state_path).unwrap();

        let loaded = ReportStateTracker::load_from(&state_path);
        assert_eq!(loaded.last_dispatched.get("weekly"), Some(&12345678));

        let _ = fs::remove_dir_all(&temp_dir);
    }
}
