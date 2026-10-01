/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */

use crate::reports::aggregator::ReportData;

/// Render the report for terminal output with UTF-8 box borders and optional ANSI colors.
pub fn render_ansi_terminal(data: &ReportData) -> String {
    let use_color = std::env::var("NO_COLOR").is_err();

    let (c_reset, c_bold, c_cyan, c_red, c_green, c_yellow, c_dim) = if use_color {
        (
            "\x1b[0m",
            "\x1b[1m",
            "\x1b[36m",
            "\x1b[31m",
            "\x1b[32m",
            "\x1b[33m",
            "\x1b[2m",
        )
    } else {
        ("", "", "", "", "", "", "")
    };

    let period_title = data.period.display_name();
    let uptime_str = format_uptime(data.stats.uptime_secs);
    let bytes_drop_str = format_bytes(data.stats.bytes_dropped);
    let bytes_acc_str = format_bytes(data.stats.bytes_accepted);

    let mut out = String::new();
    out.push_str(&format!(
        "┌────────────────────────────────────────────────────────────────────────┐\n\
         │ {bold}{cyan}fwbull Firewall — Relatório {period}{reset} {dim}({hostname}){reset} \n\
         ├────────────────────────────────────────────────────────────────────────┤\n\
         │ Janela de Coleta: {window_start} até {window_end}\n\
         │ Gerado em:        {generated_at}\n\
         ├────────────────────────────────────────────────────────────────────────┤\n\
         │ {bold}MÉTRICAS DO FIREWALL & TRÁFEGO DE REDE{reset}                                  │\n\
         │ • Uptime do Host:        {uptime:<15}   • Regras Ativas: {rules:<8}     │\n\
         │ • Pacotes Descartados:   {red}{pkts_drop:<12}{reset} • Volume Drop:   {red}{bytes_drop:<12}{reset} │\n\
         │ • Pacotes Aceitos:       {green}{pkts_acc:<12}{reset} • Volume Accept: {green}{bytes_acc:<12}{reset} │\n\
         │ • Subnets Threat Intel:  {threat_count:<12} • Allowlist IPs:  {allow_count:<8}     │\n\
         ├────────────────────────────────────────────────────────────────────────┤\n\
         │ {bold}DEFESA CONTRA AMEAÇAS & INCIDENTES (LFD / BANS){reset}                          │\n\
         │ • Total de Bloqueios:    {yellow}{total_bans:<12}{reset} (Perm: {perm_bans}, Temp: {temp_bans})            │\n\
         │ • Tentativas LFD:        {lfd_count:<12} (Brute-force auth mitigados)       │\n\
         │ • Varreduras Portscan:   {portscan_count:<12} • Anomalias Proc:  {proc_count:<8}     │\n",
        bold = c_bold,
        cyan = c_cyan,
        dim = c_dim,
        reset = c_reset,
        red = c_red,
        green = c_green,
        yellow = c_yellow,
        period = period_title,
        hostname = data.hostname,
        window_start = data.window_start,
        window_end = data.window_end,
        generated_at = data.generated_at,
        uptime = uptime_str,
        rules = data.stats.total_rules,
        pkts_drop = data.stats.packets_dropped,
        bytes_drop = bytes_drop_str,
        pkts_acc = data.stats.packets_accepted,
        bytes_acc = bytes_acc_str,
        threat_count = data.stats.threat_intel_count,
        allow_count = data.stats.allow_ips_count,
        total_bans = data.incidents.total_bans,
        perm_bans = data.incidents.perm_bans,
        temp_bans = data.incidents.temp_bans,
        lfd_count = data.incidents.lfd_triggers,
        portscan_count = data.incidents.portscan_triggers,
        proc_count = data.incidents.process_anomalies,
    ));

    if !data.incidents.lfd_by_service.is_empty() {
        out.push_str("│   Serviços mais visados:                                               │\n");
        for (srv, cnt) in data.incidents.lfd_by_service.iter().take(4) {
            out.push_str(&format!(
                "│     - {}: {} tentativas bloqueadas\n",
                srv, cnt
            ));
        }
    }

    out.push_str("├────────────────────────────────────────────────────────────────────────┤\n");
    out.push_str("│ DESTINATÁRIOS AGENDADOS                                                │\n");
    if data.recipients.is_empty() {
        out.push_str("│ • Nenhum destinatário configurado para esta periodicidade               │\n");
    } else {
        for r in &data.recipients {
            let label = if r.name.is_empty() {
                r.email.clone()
            } else {
                format!("{} <{}>", r.name, r.email)
            };
            out.push_str(&format!("│ • {:<68} │\n", label));
        }
    }
    out.push_str("└────────────────────────────────────────────────────────────────────────┘\n");

    out
}

/// Plain text fallback for terminal/log or text/plain MIME email.
pub fn render_plain_text(data: &ReportData) -> String {
    let period_title = data.period.display_name();
    let uptime_str = format_uptime(data.stats.uptime_secs);
    let bytes_drop_str = format_bytes(data.stats.bytes_dropped);
    let bytes_acc_str = format_bytes(data.stats.bytes_accepted);

    let mut out = String::new();
    out.push_str(&format!(
        "========================================================================\n\
         fwbull Firewall - Relatorio {period} ({hostname})\n\
         ========================================================================\n\
         Janela: {window_start} ate {window_end}\n\
         Gerado: {generated_at}\n\n\
         [ METRICAS DE TRAFEGO ]\n\
         - Uptime:              {uptime}\n\
         - Regras Ativas:       {rules}\n\
         - Pacotes Descartados: {pkts_drop} ({bytes_drop})\n\
         - Pacotes Aceitos:     {pkts_acc} ({bytes_acc})\n\
         - Threat Intel:        {threat_count} subnets\n\n\
         [ AMEACAS E DEFESA ]\n\
         - Total Bloqueios:     {total_bans} (Perm: {perm_bans}, Temp: {temp_bans})\n\
         - Tentativas LFD:      {lfd_count}\n\
         - Varreduras Portscan: {portscan_count}\n\
         - Anomalias Processo:  {proc_count}\n\n",
        period = period_title,
        hostname = data.hostname,
        window_start = data.window_start,
        window_end = data.window_end,
        generated_at = data.generated_at,
        uptime = uptime_str,
        rules = data.stats.total_rules,
        pkts_drop = data.stats.packets_dropped,
        bytes_drop = bytes_drop_str,
        pkts_acc = data.stats.packets_accepted,
        bytes_acc = bytes_acc_str,
        threat_count = data.stats.threat_intel_count,
        total_bans = data.incidents.total_bans,
        perm_bans = data.incidents.perm_bans,
        temp_bans = data.incidents.temp_bans,
        lfd_count = data.incidents.lfd_triggers,
        portscan_count = data.incidents.portscan_triggers,
        proc_count = data.incidents.process_anomalies,
    ));

    out.push_str("[ DESTINATARIOS ]\n");
    if data.recipients.is_empty() {
        out.push_str("- Nenhum destinatario configurado\n");
    } else {
        for r in &data.recipients {
            if r.name.is_empty() {
                out.push_str(&format!("- {}\n", r.email));
            } else {
                out.push_str(&format!("- {} <{}>\n", r.name, r.email));
            }
        }
    }

    out
}

/// Render an aesthetically pleasing, responsive HTML email body.
pub fn render_html_email(data: &ReportData) -> String {
    let period_title = data.period.display_name();
    let uptime_str = format_uptime(data.stats.uptime_secs);
    let bytes_drop_str = format_bytes(data.stats.bytes_dropped);
    let bytes_acc_str = format_bytes(data.stats.bytes_accepted);

    let mut services_rows = String::new();
    if data.incidents.lfd_by_service.is_empty() {
        services_rows.push_str("<tr><td colspan='2' style='padding: 8px; color: #718096; text-align: center;'>Nenhum ataque registrado</td></tr>");
    } else {
        for (srv, cnt) in &data.incidents.lfd_by_service {
            services_rows.push_str(&format!(
                "<tr style='border-bottom: 1px solid #edf2f7;'>\
                 <td style='padding: 10px 12px; font-weight: 500; color: #2d3748;'>{}</td>\
                 <td style='padding: 10px 12px; color: #e53e3e; font-weight: 600; text-align: right;'>{} tentativas</td>\
                 </tr>",
                html_escape(srv), cnt
            ));
        }
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>fwbull Relatório {period}</title>
  <style>
    body {{ margin: 0; padding: 0; background-color: #f7fafc; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; color: #2d3748; }}
    .container {{ max-width: 640px; margin: 24px auto; background-color: #ffffff; border-radius: 8px; overflow: hidden; box-shadow: 0 4px 6px -1px rgba(0,0,0,0.1); }}
    .header {{ background: linear-gradient(135deg, #1a202c 0%, #2d3748 100%); color: #ffffff; padding: 28px 24px; border-bottom: 4px solid #e53e3e; }}
    .badge {{ display: inline-block; background-color: #e53e3e; color: #ffffff; padding: 4px 8px; border-radius: 4px; font-size: 11px; font-weight: bold; text-transform: uppercase; margin-bottom: 8px; }}
    .title {{ margin: 0; font-size: 22px; font-weight: 700; }}
    .meta {{ margin-top: 8px; font-size: 13px; color: #cbd5e0; }}
    .content {{ padding: 24px; }}
    .grid {{ display: table; width: 100%; margin-bottom: 24px; border-collapse: separate; border-spacing: 12px; }}
    .card {{ display: table-cell; width: 50%; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 16px; }}
    .card-title {{ font-size: 12px; font-weight: 600; color: #718096; text-transform: uppercase; margin-bottom: 6px; }}
    .card-value {{ font-size: 24px; font-weight: 700; color: #1a202c; }}
    .val-danger {{ color: #e53e3e; }}
    .val-success {{ color: #38a169; }}
    .section-title {{ font-size: 16px; font-weight: 700; margin: 24px 0 12px 0; color: #1a202c; border-left: 3px solid #3182ce; padding-left: 8px; }}
    table {{ width: 100%; border-collapse: collapse; margin-bottom: 16px; font-size: 14px; }}
    th {{ background: #edf2f7; text-align: left; padding: 10px 12px; color: #4a5568; font-weight: 600; }}
    .footer {{ background: #edf2f7; color: #718096; font-size: 12px; text-align: center; padding: 16px; }}
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <div class="badge">fwbull Firewall</div>
      <h1 class="title">Relatório de Segurança {period}</h1>
      <div class="meta">
        Host: <strong>{hostname}</strong> &bull; Janela: {window_start} &rarr; {window_end}
      </div>
    </div>
    <div class="content">
      <div class="grid">
        <div class="card">
          <div class="card-title">Bloqueios no Período</div>
          <div class="card-value val-danger">{total_bans}</div>
          <div style="font-size: 12px; color: #a0aec0; margin-top: 4px;">{perm_bans} perm / {temp_bans} temp</div>
        </div>
        <div class="card">
          <div class="card-title">Pacotes Descartados</div>
          <div class="card-value val-danger">{pkts_drop}</div>
          <div style="font-size: 12px; color: #a0aec0; margin-top: 4px;">Volume: {bytes_drop}</div>
        </div>
      </div>
      <div class="grid">
        <div class="card">
          <div class="card-title">Pacotes Aceitos</div>
          <div class="card-value val-success">{pkts_acc}</div>
          <div style="font-size: 12px; color: #a0aec0; margin-top: 4px;">Volume: {bytes_acc}</div>
        </div>
        <div class="card">
          <div class="card-title">Subnets Threat Intel</div>
          <div class="card-value">{threat_count}</div>
          <div style="font-size: 12px; color: #a0aec0; margin-top: 4px;">Regras: {rules} | Uptime: {uptime}</div>
        </div>
      </div>

      <div class="section-title">Defesas LFD & Serviços Visados</div>
      <table>
        <thead>
          <tr>
            <th>Serviço</th>
            <th style="text-align: right;">Tentativas Bloqueadas</th>
          </tr>
        </thead>
        <tbody>
          {services_rows}
        </tbody>
      </table>
    </div>
    <div class="footer">
      Gerado automaticamente pelo <strong>fwbull</strong> em {generated_at}.<br>
      Host de Origem: {hostname}
    </div>
  </div>
</body>
</html>"#,
        period = period_title,
        hostname = html_escape(&data.hostname),
        window_start = data.window_start,
        window_end = data.window_end,
        generated_at = data.generated_at,
        total_bans = data.incidents.total_bans,
        perm_bans = data.incidents.perm_bans,
        temp_bans = data.incidents.temp_bans,
        pkts_drop = data.stats.packets_dropped,
        bytes_drop = bytes_drop_str,
        pkts_acc = data.stats.packets_accepted,
        bytes_acc = bytes_acc_str,
        threat_count = data.stats.threat_intel_count,
        rules = data.stats.total_rules,
        uptime = uptime_str,
        services_rows = services_rows,
    )
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1_073_741_824 {
        format!("{:.1} GB", bytes as f64 / 1_073_741_824.0)
    } else if bytes >= 1_048_576 {
        format!("{:.1} MB", bytes as f64 / 1_048_576.0)
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{} B", bytes)
    }
}

fn format_uptime(secs: u64) -> String {
    let days = secs / 86400;
    let hours = (secs % 86400) / 3600;
    let mins = (secs % 3600) / 60;
    if days > 0 {
        format!("{}d {}h", days, hours)
    } else if hours > 0 {
        format!("{}h {}m", hours, mins)
    } else {
        format!("{}m", mins)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RecipientConfig;
    use crate::reports::aggregator::{FirewallStats, ReportPeriod, SecurityIncidentSummary};

    fn sample_report_data() -> ReportData {
        ReportData {
            period: ReportPeriod::Weekly,
            generated_at: "2026-09-29 21:00:00 UTC".to_string(),
            window_start: "2026-09-22 21:00:00 UTC".to_string(),
            window_end: "2026-09-29 21:00:00 UTC".to_string(),
            hostname: "fw-node-alpha".to_string(),
            stats: FirewallStats {
                uptime_secs: 120_000,
                total_rules: 45,
                packets_dropped: 12_500,
                bytes_dropped: 1_250_000,
                packets_accepted: 140_000,
                bytes_accepted: 45_000_000,
                allow_ips_count: 5,
                deny_ips_count: 20,
                temp_deny_ips_count: 35,
                threat_intel_count: 14_000,
            },
            incidents: SecurityIncidentSummary {
                total_bans: 55,
                temp_bans: 35,
                perm_bans: 20,
                lfd_triggers: 35,
                portscan_triggers: 4,
                process_anomalies: 0,
                top_attackers: vec![("198.51.100.4".to_string(), 8)],
                lfd_by_service: vec![("sshd".to_string(), 28), ("postfix".to_string(), 7)],
                top_scanned_ports: vec![(22, 10), (80, 5)],
            },
            recipients: vec![RecipientConfig {
                name: "Admin".to_string(),
                email: "admin@empresa.com".to_string(),
            }],
        }
    }

    #[test]
    fn test_render_ansi_terminal() {
        let data = sample_report_data();
        let rendered = render_ansi_terminal(&data);
        assert!(rendered.contains("fwbull Firewall"));
        assert!(rendered.contains("fw-node-alpha"));
        assert!(rendered.contains("Admin <admin@empresa.com>"));
        assert!(rendered.contains("sshd"));
    }

    #[test]
    fn test_render_plain_text() {
        let data = sample_report_data();
        let rendered = render_plain_text(&data);
        assert!(rendered.contains("fwbull Firewall - Relatorio"));
        assert!(rendered.contains("Admin <admin@empresa.com>"));
        assert!(!rendered.contains("┌"));
    }

    #[test]
    fn test_render_html_email() {
        let data = sample_report_data();
        let html = render_html_email(&data);
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(html.contains("fw-node-alpha"));
        assert!(html.contains("sshd"));
        assert!(html.contains("28 tentativas"));
    }
}
