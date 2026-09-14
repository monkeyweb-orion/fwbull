## Context

O **fwbull** roda como um serviço de sistema contínuo (daemon) monitorando eventos de segurança (LFD, portscan, cluster mesh, process watchdog, dirwatch). Para viabilizar integração transparente com stacks de observabilidade modernas (Prometheus, VictoriaMetrics, Grafana, Datadog), é necessário exportar métricas estruturadas de forma eficiente, sem bloquear o loop assíncrono do Tokio e sem dependências pesadas de frameworks web.

## Goals / Non-Goals

**Goals:**
- Implementar um exportador HTTP `/metrics` leve baseado em `tokio::net::TcpListener` ou micro-handler HTTP nativo com zero alocação excessiva.
- Coletar métricas agregadas de todos os subsistemas do fwbull:
  - Firewall & Kernel (regras, sets allow/deny/temp_deny, contadores).
  - LFD & Watchers (detecções por serviço, bans emitidos, escalações permanentes).
  - Portscan (scans detectados, bans temporários emitidos).
  - Cluster Mesh (peers, mensagens transmitidas/recebidas/deduplicadas).
  - Process Watchdog (processos analisados, alertas emitidos, processos finalizados).
  - Métricas internas do processo (uptime, RSS memory via `/proc/self/statm`).
- Disponibilizar configuração na seção `[metrics]` do `fwbull.toml`.
- Fornecer modelo de Dashboard do Grafana pronto para uso em `dashboards/grafana-fwbull.json`.

**Non-Goals:**
- Incluir servidor de time-series completo ou banco de dados no fwbull (apenas exportamos a interface `/metrics` para scraping).
- Adicionar frameworks web volumosos (ex: actix-web ou axum pesados); o HTTP responder do fwbull usa I/O assíncrono direto com Tokio para manter a pegada em < 15MB RSS.

## Decisions

### 1. Registry de Métricas Centralizado (`MetricsRegistry`)
- **Decisão**: Criar um struct `MetricsRegistry` baseado em tipos atômicos (`AtomicU64`, `AtomicUsize`) e `RwLock` para coletas instantâneas sem contenção de lock.
- **Integração com Event Bus**:
  - O `MetricsRegistry` se inscreve ou escuta eventos do `EventBus` (`SecurityEvent`, `ProcessAlertEvent`, `ClusterSyncMessage`) incrementando contadores automaticamente de forma desacoplada.
- **Racional**: Garante que os módulos de segurança apenas publiquem eventos normais, enquanto o registry de métricas atualiza suas séries temporais de forma transparente.

### 2. Formato de Saída OpenMetrics / Prometheus
- **Decisão**: Gerar a formatação de texto padrão linha a linha com metadados `# HELP` e `# TYPE` (`counter`, `gauge`).
- **Exemplo de Métricas**:
  - `fwbull_uptime_seconds`: Gauge de segundos desde a inicialização do daemon.
  - `fwbull_process_resident_memory_bytes`: Gauge da memória RSS atual.
  - `fwbull_rules_count`: Gauge do total de regras geradas.
  - `fwbull_allow_ips_total`: Gauge de IPs na lista de permissão.
  - `fwbull_deny_ips_total`: Gauge de IPs na lista de negação.
  - `fwbull_temp_deny_ips_active`: Gauge de bans temporários atualmente ativos.
  - `fwbull_lfd_detections_total{service="sshd"}`: Counter de tentativas maliciosas identificadas.
  - `fwbull_lfd_bans_total`: Counter de bans emitidos pelo LFD.
  - `fwbull_lfd_escalations_total`: Counter de escalações para ban permanente.
  - `fwbull_portscan_events_total`: Counter de varreduras de porta detectadas.
  - `fwbull_cluster_peers_total`: Gauge de peers configurados no cluster.
  - `fwbull_cluster_packets_rx_total` / `tx_total`: Counters de pacotes de sincronização.

### 3. Servidor HTTP Embutido no Tokio
- **Decisão**: Criar `MetricsServer` que faz bind em `metrics.bind_addr` (default `127.0.0.1:9100`).
- Ao receber uma requisição HTTP `GET /metrics` ou `GET /`:
  - Extrai as métricas atuais do `MetricsRegistry` e backend do firewall.
  - Retorna `HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\n\r\n<payload>`.
- Caso seja outra rota, retorna `404 Not Found`.

### 4. Configuração `[metrics]` em `fwbull.toml`
```toml
[metrics]
enabled = true
bind_addr = "127.0.0.1:9100"
path = "/metrics"
```

## Risks / Trade-offs

- **[Risco] Segurança do endpoint de métricas exposto para a internet**:
  - *Mitigação*: Por padrão, o `bind_addr` escuta em `127.0.0.1:9100` (loopback apenas). Se o operador alterar para `0.0.0.0:9100`, a porta 9100 deve ser controlada via regra de porta no `fwbull.toml` ou acesso restrito a IPs de monitoramento.
- **[Risco] Overhead em coletas frequentes do Prometheus (scraping de 1s a 15s)**:
  - *Mitigação*: Quase todos os contadores usam operações atômicas em memória (`fetch_add`). A leitura do set de bans é assíncrona e rápida.
