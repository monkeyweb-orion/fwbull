## Purpose

Provê orquestração de Alta Disponibilidade (HA) e failover ativo/passivo para clusters de gateways fwbull integrados a keepalived (VRRP) e conntrackd.

## ADDED Requirements

### Requirement: Notificação de transição de estado de cluster
The system SHALL provide the subcommand `fwbull cluster notify --state <master|backup|fault>` for integration with keepalived transition scripts.

#### Scenario: Transição para estado Master
- **WHEN** o nó assume a liderança do VIP e executa `fwbull cluster notify --state master`
- **THEN** o sistema executa o flush/commit das conexões conntrack externas no kernel e atualiza o estado operacional para processamento ativo.

#### Scenario: Transição para estado Backup ou Fault
- **WHEN** o nó perde a liderança do VIP e executa `fwbull cluster notify --state backup` ou `fault`
- **THEN** o sistema comuta seu modo operacional para escuta passiva, preservando a recepção de conexões e sincronizações pelo conntrackd.

### Requirement: Healthcheck para automação de VRRP
The system MUST provide the subcommand `fwbull cluster healthcheck` to validate the status of the nftables engine and the fwbull daemon, returning a binary exit code for keepalived consumption.

#### Scenario: Nó de firewall saudável
- **WHEN** as tabelas do nftables estão carregadas e o subsistema de filtragem está respondendo normalmente
- **THEN** o comando `fwbull cluster healthcheck` finaliza com código de saída 0.

#### Scenario: Falha no subsistema de firewall
- **WHEN** as tabelas do nftables foram corrompidas ou o daemon fwbull está inacessível
- **THEN** o comando `fwbull cluster healthcheck` finaliza com código de saída diferente de zero.

### Requirement: Verificação de paridade de regras no cluster
The system SHALL permit rule and configuration parity validation across cluster nodes via the `fwbull cluster verify-parity` subcommand.

#### Scenario: Validação de consistência do ruleset
- **WHEN** o operador executa `fwbull cluster verify-parity`
- **THEN** o comando exibe o hash criptográfico SHA256 do ruleset compilado e do arquivo de configuração para verificação de consistência entre peers.
