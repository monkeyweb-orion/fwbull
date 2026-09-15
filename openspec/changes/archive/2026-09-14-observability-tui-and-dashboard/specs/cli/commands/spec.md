## ADDED Requirements

### Requirement: Binário dedicado de monitoramento visual interativo no terminal (fwbulltop)
The system SHALL provide the dedicated `fwbulltop` binary offering an interactive real-time terminal dashboard displaying packet throughput sparklines, recent ban records with GeoIP country codes, top targeted ports, and live daemon resource metrics (CPU%, RAM RSS, uptime), keeping the core `fwbull` binary minimal and ultralight.

#### Scenario: Execução do painel TUI interativo
- **WHEN** o administrador executa `fwbulltop` (com flag opcional `-c /path/to/fwbull.toml`)
- **THEN** o terminal entra em modo de tela cheia (alternate screen) e renderiza em tempo real as métricas de tráfego, bans ativos e uso de recursos com taxa de atualização configurável.

#### Scenario: Interação e encerramento do painel TUI
- **WHEN** o usuário pressiona a tecla `q` ou `Esc` no painel TUI
- **THEN** a interface encerra graciosamente e restaura o estado anterior do terminal sem corrupção de cursor.

