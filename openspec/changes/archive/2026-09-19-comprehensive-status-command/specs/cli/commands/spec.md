## MODIFIED Requirements

### Requirement: Comandos de controle de ciclo de vida
The system SHALL / O sistema DEVE fornecer comandos claros para iniciar (`start`), parar (`stop`), reiniciar (`restart`), verificar o estado detalhado (`status`) e auditar serviços/portas (`audit` / `check-ports`).

#### Scenario: Consulta de status
- **WHEN** o usuário executa `fwbull status` (ou a flag `-s`/`--status`, ou executa `fwbull` sem subcomando)
- **THEN** o sistema exibe um relatório estruturado e categorizado cobrindo todos os módulos do firewall divididos em 5 grupos operacionais: Core Engine & Kernel (tabela carregada, testing mode, SYN flood, connlimit, portflood), Threat Defense & Reputation (LFD, Portscan, Threat Intel, AbuseIPDB, GeoIP, DynDNS), Host & Process Integrity (Real-Time ProcMon cn_proc, Process Watchdog PT, Dirwatch), Mesh, Access & Microservices (Cluster Mesh, Port Knocking, Containers, Messenger), e Management, APIs & Telemetry (Admin API, Prometheus Metrics, Cloudflare Edge WAF, Notificações, Sockets IPC).

#### Scenario: Execução de auditoria de portas
- **WHEN** o usuário executa `fwbull audit`
- **THEN** o sistema exibe uma tabela detalhada com todos os processos, portas em escuta, IPs de bind e status de cobertura pelo firewall.
