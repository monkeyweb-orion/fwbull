## MODIFIED Requirements

### Requirement: Binário dedicado de monitoramento visual interativo no terminal (fwbulltop)
The system SHALL provide the dedicated `fwbulltop` binary offering an interactive real-time terminal dashboard displaying packet throughput sparklines, recent ban records with GeoIP country codes, top targeted ports, engine shield module statuses (including LFD, Portscan, SYN Flood, Cluster, and Process Monitor), and live daemon resource metrics (CPU%, RAM RSS, uptime), keeping the core `fwbull` binary minimal and ultralight.

#### Scenario: Execução do painel TUI interativo
- **WHEN** o administrador executa `fwbulltop` (com flag opcional `-c /path/to/fwbull.toml`)
- **THEN** o terminal entra em modo de tela cheia (alternate screen) e renderiza em tempo real as métricas de tráfego, bans ativos, status dos escudos do motor (incluindo `Process Monitor`) e uso de recursos com taxa de atualização configurável.

#### Scenario: Visualização do status do Process Monitor nos Engine Shields
- **WHEN** o painel TUI renderiza o card de módulos "Engine Shields"
- **THEN** o sistema exibe o status do `Process Monitor` como `ENABLED (<action>)` (com ação configurada, ex: `kill`, `log`, `alert`) se ativado, ou `DISABLED` se desativado.

#### Scenario: Alternância entre visualização de bans de rede e anomalias de processos
- **WHEN** o usuário pressiona `Tab` ou `p` durante a execução do `fwbulltop`
- **THEN** o painel alterna a tabela central entre o registro de bloqueios de rede (`Active Ban & Threat Registry`) e os eventos/anomalias de processos interceptados (`Process Anomalies & Interceptions`).

#### Scenario: Interação e encerramento do painel TUI
- **WHEN** o usuário pressiona a tecla `q` ou `Esc` no painel TUI
- **THEN** a interface encerra graciosamente e restaura o estado anterior do terminal sem corrupção de cursor.
