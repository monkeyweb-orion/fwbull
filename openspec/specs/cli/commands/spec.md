## Purpose

Interface de linha de comando para operadores e daemons gerenciarem o ciclo de vida do firewall, modificarem regras, gerarem autocompletions e importarem configurações legadas.

## Requirements

### Requirement: Comandos de controle de ciclo de vida
O sistema DEVE fornecer comandos claros para iniciar (`start`), parar (`stop`), reiniciar (`restart`), verificar o estado (`status`) e auditar serviços/portas (`audit` / `check-ports`).

#### Scenario: Consulta de status
- **WHEN** o usuário executa `fwbull status`
- **THEN** o sistema exibe se a tabela `inet fwbull` está ativa, quantidade de regras e número de IPs bloqueados/permitidos.

#### Scenario: Execução de auditoria de portas
- **WHEN** o usuário executa `fwbull audit`
- **THEN** o sistema exibe uma tabela detalhada com todos os processos, portas em escuta, IPs de bind e status de cobertura pelo firewall.

### Requirement: Comandos de manipulação rápida de IPs
O sistema DEVE prover opções de linha de comando para adicionar ou remover IPs nas listas de permissão, bloqueio permanente e bloqueio temporário com anotação de comentário/motivo.

#### Scenario: Bloqueio permanente de IP via CLI
- **WHEN** o usuário executa `fwbull --deny 192.0.2.1 "Tentativa de ataque"`
- **THEN** o IP 192.0.2.1 é adicionado ao set de bloqueio do nftables e persistido na lista de negação com o comentário fornecido.

#### Scenario: Bloqueio temporário de IP via CLI
- **WHEN** o usuário executa `fwbull --temp-deny 198.51.100.2 3600 "Brute force detectado"`
- **THEN** o IP é adicionado ao set temporário com expiração de 3600 segundos.

### Requirement: Subcomando de geração de completions
O sistema DEVE fornecer o subcomando `fwbull completions <shell>` que emite o script de autocompletion para stdout compatível com o shell especificado (`bash`, `zsh`, `fish`, `powershell`, `elvish`).

#### Scenario: Geração de script para Bash
- **WHEN** o usuário executa `fwbull completions bash`
- **THEN** o sistema gera na saída padrão o script completo de autocompletion com suporte a todos os subcomandos, opções curtas e longas.

### Requirement: Subcomando de importação do CSF
O sistema DEVE fornecer o subcomando `fwbull import-csf <caminho_csf_conf>` com opções de visualização (`--dry-run`), arquivo de saída (`-o / --output`) e inclusão de listas de IP (`--include-lists`).

#### Scenario: Importação em modo dry-run
- **WHEN** o usuário executa `fwbull import-csf /etc/csf/csf.conf --dry-run`
- **THEN** o sistema analisa a configuração do CSF, exibe um relatório com portas mapeadas, parâmetros de LFD convertidos, avisos de opções não suportadas e o preview do `fwbull.toml` gerado sem sobrescrever arquivos.

### Requirement: Binário dedicado de monitoramento visual interativo no terminal (fwbulltop)
The system SHALL provide the dedicated `fwbulltop` binary offering an interactive real-time terminal dashboard displaying packet throughput sparklines, recent ban records with GeoIP country codes, top targeted ports, and live daemon resource metrics (CPU%, RAM RSS, uptime), keeping the core `fwbull` binary minimal and ultralight.

#### Scenario: Execução do painel TUI interativo
- **WHEN** o administrador executa `fwbulltop` (com flag opcional `-c /path/to/fwbull.toml`)
- **THEN** o terminal entra em modo de tela cheia (alternate screen) e renderiza em tempo real as métricas de tráfego, bans ativos e uso de recursos com taxa de atualização configurável.

#### Scenario: Interação e encerramento do painel TUI
- **WHEN** o usuário pressiona a tecla `q` ou `Esc` no painel TUI
- **THEN** a interface encerra graciosamente e restaura o estado anterior do terminal sem corrupção de cursor.

### Requirement: Subcomando de gerenciamento e atualização GeoIP (fwbull geoip update)
The system SHALL / O sistema DEVE fornecer o subcomando `fwbull geoip update` que realiza o download das zonas dos países configurados no `fwbull.toml`, valida sua integridade, salva em disco de forma atômica e opcionalmente recarrega os sets do firewall em execução.

#### Scenario: Atualização manual via CLI
- **WHEN** o operador executa `fwbull geoip update`
- **THEN** o sistema baixa as zonas necessárias para os países listados em `cc_deny`, `cc_allow` e `cc_allow_ports`, reportando na tela o número de subredes carregadas por país.

#### Scenario: Atualização com recarga no firewall ativo
- **WHEN** o operador executa `fwbull geoip update --reload` em um sistema com o daemon em execução
- **THEN** o sistema baixa as bases e aplica imediatamente a transação de atualização dos sets correspondentes no `nftables`.

### Requirement: Subcomando de inspeção de estado do GeoIP (fwbull geoip status)
The system SHALL / O sistema DEVE fornecer o subcomando `fwbull geoip status` para consultar o diretório configurado, a lista de países disponíveis localmente, a contagem de subredes IPv4/IPv6, a data da última modificação dos arquivos e se os países configurados no firewall estão cobertos.

#### Scenario: Inspeção com bases presentes
- **WHEN** o operador executa `fwbull geoip status`
- **THEN** o sistema exibe uma tabela detalhada contendo o código de cada país, quantidade de CIDRs, data do arquivo local e aviso caso algum país configurado no `fwbull.toml` esteja ausente no disco.

#### Scenario: Inspeção com diretório vazio ou não inicializado
- **WHEN** o operador executa `fwbull geoip status` em um ambiente sem bases baixadas
- **THEN** o sistema alerta que nenhuma base foi encontrada no caminho configurado e sugere a execução de `fwbull geoip update`.

