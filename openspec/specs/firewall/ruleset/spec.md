## Purpose

Compila configurações declarativas em formato TOML para instruções de regras nftables e as aplica atomicamente no kernel.

## Requirements

### Requirement: Filtragem declarativa de portas TCP e UDP
O sistema DEVE processar listas de portas e ranges de portas para tráfego de entrada e saída em TCP e UDP (`tcp_in`, `tcp_out`, `udp_in`, `udp_out`), registrando pacotes com prefixo `fwbull-scan: ` quando a detecção de port scan estiver habilitada, e aplicando regras de SYN Flood, Connlimit e Portflood quando configuradas.

#### Scenario: Aplicação de portas permitidas na entrada
- **WHEN** a configuração define `tcp_in = [22, 80, 443]`
- **THEN** o ruleset compilado permite conexões TCP de entrada para as portas 22, 80 e 443 e descarta as demais portas não explicitamente liberadas.

#### Scenario: Suporte a ranges de portas
- **WHEN** a configuração define uma faixa de portas como `tcp_in = ["3000:3050"]` ou `[22, "8000:9000"]`
- **THEN** o ruleset compila as faixas de portas corretamente para as regras do nftables.

#### Scenario: Logging de pacotes para portas fechadas (Portscan)
- **WHEN** a detecção de port scan estiver ativada na configuração
- **THEN** tentativas de novas conexões TCP (`tcp flags syn`) em portas não autorizadas são logadas com prefixo `fwbull-scan: ` antes do descarte.

#### Scenario: Aplicação de rate limiting de SYN Flood
- **WHEN** `synflood.enabled = true`
- **THEN** o ruleset inclui `tcp flags syn limit rate over <rate> burst <burst> packets drop` no início da chain de input.

### Requirement: Modo de teste para prevenção de bloqueio acidental
O sistema DEVE fornecer um modo de teste (`testing_mode = true`) que desativa as regras automaticamente após um intervalo pré-determinado para prevenir perda acidental de acesso SSH por erro de configuração.

#### Scenario: Execução em modo de teste
- **WHEN** o firewall é iniciado com `testing_mode = true`
- **THEN** o sistema programa um timer de rollback para reverter as regras e avisa o operador no log.
