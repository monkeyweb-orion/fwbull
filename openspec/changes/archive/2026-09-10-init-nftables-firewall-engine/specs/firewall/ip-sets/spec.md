## Purpose

Gerencia conjuntos dinâmicos de endereços IP (IPv4 e IPv6) para permitir, bloquear permanentemente ou bloquear temporariamente tráfego com lookup em tempo constante.

## ADDED Requirements

### Requirement: Sets nativos do nftables para allowlist e denylist
O sistema DEVE criar e alimentar conjuntos (*sets*) do nftables para armazenar IPs e CIDRs permitidos (`allow_ipv4`, `allow_ipv6`) e bloqueados (`deny_ipv4`, `deny_ipv6`), avaliando a allowlist com prioridade sobre a denylist.

#### Scenario: Pacote originado de IP em allowlist
- **WHEN** um pacote com endereço IP presente no set `allow_ipv4` atinge o firewall
- **THEN** o firewall aceita o pacote antes da regra de drop geral ou denylist.

#### Scenario: Pacote originado de IP em denylist
- **WHEN** um pacote com endereço IP presente no set `deny_ipv4` atinge o firewall
- **THEN** o firewall descarta o pacote imediatamente.

### Requirement: Bloqueios temporários com tempo de expiração
O sistema DEVE suportar inclusão de endereços IP com temporizador de expiração (*TTL* ou flag `timeout` nativa do nftables), removendo o bloqueio automaticamente ao término do período.

#### Scenario: Expiração de bloqueio temporário
- **WHEN** um IP é adicionado com duração temporária de 300 segundos
- **THEN** o pacote desse IP é descartado durante os 300 segundos e liberado automaticamente após esse tempo.
