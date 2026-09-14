## Why

Operar firewalls e sistemas de prevenção de intrusão em servidores de missão crítica exige visibilidade em tempo real sobre ameaças, taxas de descarte de pacotes, saturação de regras e saúde dos daemons. Atualmente, o `fwbull` registra eventos em logs (stdout/syslog/webhooks), mas não exporta métricas estruturadas consumíveis por plataformas padrão da indústria como **Prometheus**, **VictoriaMetrics** e **Grafana**.

Esta mudança introduz um subsistema de métricas nativo, ultraleve e de zero-overhead no daemon do `fwbull`, expondo um endpoint HTTP padrão `/metrics` e fornecendo um dashboard oficial pré-configurado do Grafana.

## What Changes

- **Nova Seção de Configuração `[metrics]`**:
  - Habilitação (`enabled = true`), porta/endereço de bind (`bind_addr = "127.0.0.1:9100"` ou `0.0.0.0:9100`), caminho (`path = "/metrics"`) e intervalo de scraping/atualização.
- **Servidor HTTP Embutido Ultraleve**:
  - Endpoint assíncrono `/metrics` no Tokio sem puxar frameworks web pesados, gerando a saída no formato de texto padrão OpenMetrics / Prometheus.
- **Instrumentação e Coleta de Métricas**:
  - **Firewall & Kernel**: Pacotes e bytes dropados por chain e contadores de sets do `nftables`.
  - **LFD & Detecção**: Contagem de bans temporários e permanentes ativos, taxa de detecção por serviço/regra (`ssh`, `dovecot`, `custom`).
  - **Cluster Mesh**: Contagem de peers ativos, pacotes de sincronização transmitidos, recebidos e descartados.
  - **Portscan & Watchdog**: Incidentes de varredura de portas detectados, alertas de processos maliciosos e ações tomadas.
  - **Saúde do Processo**: Uptime (segundos), memória residente (RSS MB) e threads ativas do `fwbull`.
- **Dashboard Oficial do Grafana**:
  - Arquivo `dashboards/grafana-fwbull.json` com painéis de tráfego bloqueado, gauge de bans ativos, gráfico temporal de ataques por serviço e status do cluster mesh.

## Capabilities

### New Capabilities
- `metrics/prometheus`: Endpoint HTTP `/metrics` exportando métricas de rede, LFD, kernel e cluster no padrão Prometheus/OpenMetrics.
- `observability/grafana`: Modelo de dashboard do Grafana pronto para importação.

### Modified Capabilities
<!-- Nenhuma especificação de capacidades existentes está sendo alterada -->

## Impact

- Adição do módulo `src/metrics/` e integração no daemon em `src/main.rs`.
- Extensão do `src/config/mod.rs` com `MetricsConfig`.
- Adição do diretório `dashboards/` no repositório.
- Impacto de memória RSS desprezível (< 1MB) e zero impacto na latência de processamento de pacotes do kernel.
