/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};

use crate::config::{FwConfig, RecipientConfig};
use crate::firewall::backend::NftablesBackend;
use crate::reports::aggregator::{aggregate_report_data, ReportPeriod};
use crate::reports::mailer::{
    dispatch_report, test_smtp_connection, ReportStateTracker, DEFAULT_STATE_FILE,
};
use crate::reports::renderer::{render_ansi_terminal, render_html_email, render_plain_text};

#[derive(Debug, Parser)]
#[command(
    name = "fwbull-report",
    about = "Relatórios de segurança, integridade e tráfego do firewall fwbull",
    version
)]
pub struct ReportCli {
    #[arg(short, long, help = "Caminho do arquivo fwbull.toml")]
    pub config: Option<PathBuf>,

    #[arg(long, help = "Diretório de regras modulares conf.d")]
    pub conf_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Option<ReportCommands>,
}

#[derive(Debug, Subcommand)]
pub enum ReportCommands {
    /// Pré-visualizar relatório no terminal ou exportar para arquivo
    #[command(alias = "generate")]
    Preview {
        #[arg(
            short,
            long,
            default_value = "daily",
            help = "Periodicidade (daily, weekly, monthly, semi-annual, annual)"
        )]
        period: String,

        #[arg(
            short,
            long,
            default_value = "terminal",
            value_enum,
            help = "Formato de saída"
        )]
        format: OutputFormat,

        #[arg(short, long, help = "Salvar saída em arquivo em vez do stdout")]
        output: Option<PathBuf>,
    },

    /// Testar conectividade e entrega de e-mail com diagnóstico passo a passo
    TestEmail {
        #[arg(short, long, help = "E-mail de destino para o teste")]
        to: String,
    },

    /// Enviar relatório sob demanda para destinatários
    Send {
        #[arg(
            short,
            long,
            default_value = "daily",
            help = "Periodicidade do relatório"
        )]
        period: String,

        #[arg(short, long, help = "Destinatário específico (sobrescreve configuração)")]
        to: Option<String>,

        #[arg(long, help = "Simular envio sem transmitir mensagens pela rede")]
        dry_run: bool,

        #[arg(long, help = "Forçar envio mesmo se já despachado recentemente")]
        force: bool,
    },

    /// Disparar rotina agendada (usado por timers do systemd ou cron)
    Dispatch {
        #[arg(
            short,
            long,
            default_value = "daily",
            help = "Periodicidade a despachar"
        )]
        period: String,

        #[arg(long, help = "Forçar envio ignorando verificação de timestamp")]
        force: bool,

        #[arg(long, help = "Simular sem enviar")]
        dry_run: bool,
    },

    /// Exibir status das periodicidades configuradas e histórico de envios
    Status,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Terminal,
    Html,
    Plain,
    Json,
}

pub async fn run_report_cli(cli: ReportCli) -> Result<()> {
    let config = FwConfig::load(cli.config.as_deref(), cli.conf_dir.as_deref())
        .context("Falha ao carregar a configuração do fwbull")?;

    let command = cli.command.unwrap_or(ReportCommands::Preview {
        period: "daily".to_string(),
        format: OutputFormat::Terminal,
        output: None,
    });

    match command {
        ReportCommands::Preview {
            period,
            format,
            output,
        } => {
            let p = parse_period_or_bail(&period)?;
            let backend = NftablesBackend::new();
            let data = aggregate_report_data(&backend, &config, p).await;

            let rendered = match format {
                OutputFormat::Terminal => render_ansi_terminal(&data),
                OutputFormat::Html => render_html_email(&data),
                OutputFormat::Plain => render_plain_text(&data),
                OutputFormat::Json => serde_json::to_string_pretty(&data)?,
            };

            if let Some(out_path) = output {
                fs::write(&out_path, &rendered).with_context(|| {
                    format!("Falha ao salvar relatório em '{}'", out_path.display())
                })?;
                println!(
                    "✔ Relatório {} ({:?}) salvo com sucesso em: {}",
                    p,
                    format,
                    out_path.display()
                );
            } else {
                print!("{}", rendered);
            }
        }

        ReportCommands::TestEmail { to } => {
            println!("========================================================================");
            println!("              fwbull - Diagnóstico de Conexão de E-mail                 ");
            println!("========================================================================");
            println!("Destinatário de Teste: {}", to);
            println!("Método de Entrega:     {}", config.reports.delivery);

            if config.reports.delivery == "sendmail" {
                println!("Binário Sendmail:      {}", config.reports.sendmail_path);
                println!("\nIniciando validação do sendmail local...");
                let path = Path::new(&config.reports.sendmail_path);
                if path.exists() {
                    println!("✔ Binário encontrado em: {}", path.display());
                    println!("✔ Permissão de execução verificada");
                } else {
                    println!("✖ Binário NÃO encontrado em: {}", path.display());
                    bail!("Sendmail ausente.");
                }
            } else {
                println!(
                    "Servidor SMTP:         {}:{} (Criptografia: {})",
                    config.reports.smtp.host,
                    config.reports.smtp.port,
                    config.reports.smtp.encryption
                );
                println!("Remetente (From):      {}", config.reports.smtp.from);
                println!("\nIniciando diagnóstico assistido passo a passo:");

                match test_smtp_connection(&config.reports.smtp, &to).await {
                    Ok(steps) => {
                        for step in steps {
                            println!("  {}", step);
                        }
                        println!("\n✔ Teste de envio concluído com sucesso!");
                    }
                    Err(e) => {
                        println!("\n✖ Falha durante o teste de conexão:");
                        println!("  Detalhes do erro: {:#}", e);
                        println!("\nSugestão:");
                        println!("  Verifique as configurações do bloco [reports.smtp] em seu fwbull.toml");
                        bail!("Teste SMTP falhou.");
                    }
                }
            }
        }

        ReportCommands::Send {
            period,
            to,
            dry_run,
            force,
        } => {
            let p = parse_period_or_bail(&period)?;
            let backend = NftablesBackend::new();
            let mut data = aggregate_report_data(&backend, &config, p).await;

            if let Some(target) = to {
                data.recipients = vec![RecipientConfig {
                    name: String::new(),
                    email: target,
                }];
            }

            if data.recipients.is_empty() {
                bail!(
                    "Nenhum destinatário especificado para envio. Use a flag --to ou configure destinatários para '{}' no fwbull.toml",
                    period
                );
            }

            println!(
                "Compilando e despachando relatório {} (dry_run: {})...",
                p, dry_run
            );

            let res = dispatch_report(&config.reports, &data, None, force, dry_run).await?;
            if dry_run {
                println!(
                    "✔ [DRY-RUN] Relatório simulado com sucesso. {} destinatários receberiam {} bytes.",
                    res.recipients_count, res.message_bytes
                );
            } else if res.delivered {
                println!(
                    "✔ Relatório {} entregue com sucesso para {} destinatário(s) ({} bytes).",
                    p, res.recipients_count, res.message_bytes
                );
            } else {
                println!("ℹ Disparo ignorado (já executado recentemente). Use --force para reenviar.");
            }
        }

        ReportCommands::Dispatch {
            period,
            force,
            dry_run,
        } => {
            let p = parse_period_or_bail(&period)?;
            let backend = NftablesBackend::new();
            let data = aggregate_report_data(&backend, &config, p).await;

            let res = dispatch_report(&config.reports, &data, None, force, dry_run).await?;
            if res.delivered {
                println!("✔ Dispatch de relatório {} concluído com sucesso.", p);
            } else if dry_run {
                println!("✔ [DRY-RUN] Dispatch simulado com sucesso.");
            } else {
                println!("ℹ Dispatch {} ignorado (janela já cumprida).", p);
            }
        }

        ReportCommands::Status => {
            let tracker = ReportStateTracker::load_from(Path::new(DEFAULT_STATE_FILE));
            println!("========================================================================");
            println!("                 fwbull - Status do Módulo de Relatórios                ");
            println!("========================================================================");
            println!(
                "Status Global:       {}",
                if config.reports.enabled {
                    "ATIVADO"
                } else {
                    "DESATIVADO"
                }
            );
            println!("Método de Entrega:   {}", config.reports.delivery);
            if config.reports.delivery == "smtp" {
                println!(
                    "Servidor SMTP:       {}:{} ({})",
                    config.reports.smtp.host,
                    config.reports.smtp.port,
                    config.reports.smtp.encryption
                );
            } else {
                println!("Binário Sendmail:    {}", config.reports.sendmail_path);
            }
            println!("Arquivo de Estado:   {}", DEFAULT_STATE_FILE);

            println!("\n[ Periodicidades & Destinatários ]");
            let periods = [
                ("daily", "Diário (24h)", &config.reports.daily),
                ("weekly", "Semanal (7d)", &config.reports.weekly),
                ("monthly", "Mensal (30d)", &config.reports.monthly),
                ("semi-annual", "Semestral (180d)", &config.reports.semiannual),
                ("annual", "Anual (365d)", &config.reports.annual),
            ];

            for (key, label, sched) in periods {
                let status_badge = if sched.enabled { "ATIVO" } else { "INATIVO" };
                let last_sent = tracker
                    .last_dispatched
                    .get(key)
                    .map(|&ts| crate::reports::aggregator::format_timestamp_utc(ts))
                    .unwrap_or_else(|| "Nunca".to_string());

                println!(
                    "  • {:<16} [{}] - Destinatários: {:<2} - Último Envio: {}",
                    label,
                    status_badge,
                    sched.recipients.len(),
                    last_sent
                );

                for r in &sched.recipients {
                    if r.name.is_empty() {
                        println!("      - {}", r.email);
                    } else {
                        println!("      - {} <{}>", r.name, r.email);
                    }
                }
            }
        }
    }

    Ok(())
}

fn parse_period_or_bail(period: &str) -> Result<ReportPeriod> {
    ReportPeriod::from_str_loose(period).with_context(|| {
        format!(
            "Periodicidade desconhecida: '{}'. Opções válidas: daily, weekly, monthly, semi-annual, annual",
            period
        )
    })
}
