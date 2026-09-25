## Purpose

Exportador HTTP nativo de métricas no formato padrão Prometheus/OpenMetrics para monitoramento contínuo de status, performance, ataques bloqueados e saúde do firewall e daemons do fwbull.

## Requirements

### Requirement: Endpoint HTTP `/metrics` compatível com Prometheus
O sistema DEVE expor um endpoint HTTP acessível via método `GET` no caminho configurado (padrão `/metrics`) que responde com `Content-Type: text/plain; version=0.0.4` contendo métricas com `# HELP` e `# TYPE`.

#### Scenario: Requisição de métricas via HTTP GET
- **WHEN** um coletor Prometheus realiza um `GET /metrics` no endereço configurado (ex: `http://127.0.0.1:9100/metrics`)
- **THEN** o fwbull responde com status HTTP 200 e payload de texto formatado com métricas ativas e descrições válidas.

### Requirement: Coleta de métricas de firewall e conjuntos nftables
O subsistema de métricas DEVE contabilizar com exatidão a quantidade total de regras ativas, elementos em sets de permissão (`fwbull_allow_ips_total`), negação permanente (`fwbull_deny_ips_total`), bans temporários ativos (`fwbull_temp_deny_ips_active`) e contadores de pacotes/bytes dropados, mantendo contadores atualizados em memória de forma atômica ou realizando sincronizações pontuais de baixo custo sem execução contínua de subprocessos frequentes.

#### Scenario: Contabilização de bans ativos
- **WHEN** há 5 IPs temporariamente bloqueados e 10 IPs permanentemente bloqueados
- **THEN** a resposta inclui `fwbull_temp_deny_ips_active 5` e `fwbull_deny_ips_total 10`.

#### Scenario: Atualização eficiente de métricas de conjuntos
- **WHEN** bans temporários ou definitivos são adicionados ou expirados no firewall
- **THEN** as métricas correspondentes são atualizadas atomicamente em memória sem disparar processos concorrentes repetitivos de consulta via `nft`.

### Requirement: Coleta de métricas de detecção LFD, portscan e watchdog
O subsistema DEVE expor contadores acumulados de violações detectadas (`fwbull_lfd_detections_total{service="..."}`), escalações para ban permanente (`fwbull_lfd_escalations_total`), portscans bloqueados (`fwbull_portscan_events_total`) e alertas de processos suspeitos (`fwbull_process_alerts_total`).

#### Scenario: Registro de ataques SSH detectados pelo LFD
- **WHEN** o LFD detecta tentativas de força bruta no serviço SSH
- **THEN** o contador `fwbull_lfd_detections_total{service="sshd"}` é incrementado e refletido na próxima consulta do `/metrics`.

### Requirement: Coleta de métricas do cluster mesh e saúde do processo
O subsistema DEVE expor o status de peers do cluster (`fwbull_cluster_peers_total`), pacotes trocados (`fwbull_cluster_packets_rx_total`, `tx_total`) e métricas de processo do daemon (uptime em segundos `fwbull_uptime_seconds` e memória residente `fwbull_process_resident_memory_bytes`).

#### Scenario: Monitoramento do cluster mesh
- **WHEN** o cluster possui 3 peers configurados
- **THEN** o endpoint exporta `fwbull_cluster_peers_total 3` e o total de mensagens sincronizadas.
