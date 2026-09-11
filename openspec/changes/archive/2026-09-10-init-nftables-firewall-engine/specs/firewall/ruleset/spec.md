## Purpose

Compila configurações declarativas em formato TOML para instruções de regras nftables e as aplica atomicamente no kernel.

## ADDED Requirements

### Requirement: Filtragem declarativa de portas TCP e UDP
O sistema DEVE processar listas de portas e ranges de portas para tráfego de entrada e saída em TCP e UDP (`tcp_in`, `tcp_out`, `udp_in`, `udp_out`).

#### Scenario: Aplicação de portas permitidas na entrada
- **WHEN** a configuração define `tcp_in = [22, 80, 443]`
- **THEN** o ruleset compilado permite conexões TCP de entrada para as portas 22, 80 e 443 e descarta as demais portas não explicitamente liberadas.

#### Scenario: Suporte a ranges de portas
- **WHEN** a configuração define uma faixa de portas como `tcp_in = ["3000:3050"]` ou `[22, "8000:9000"]`
- **THEN** o ruleset compila as faixas de portas corretamente para as regras do nftables.

### Requirement: Modo de teste para prevenção de bloqueio acidental
O sistema DEVE fornecer um modo de teste (`testing_mode = true`) que desativa as regras automaticamente após um intervalo pré-determinado para prevenir perda acidental de acesso SSH por erro de configuração.

#### Scenario: Execução em modo de teste
- **WHEN** o firewall é iniciado com `testing_mode = true`
- **THEN** o sistema programa um timer de rollback para reverter as regras e avisa o operador no log.
