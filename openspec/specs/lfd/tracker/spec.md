## Purpose

Acumula e rastreia o histórico de falhas por endereço IP em janelas de tempo deslizantes, acionando o bloqueio automático no firewall ao atingir o limite configurado.

## Requirements

### Requirement: Janela deslizante de contagem de falhas
The system SHALL record failure attempts per IP address within a sliding time window (`failure_window_secs`), and MUST prune expired failure entries periodically and when capacity thresholds are reached to prevent unbounded memory growth under distributed attacks.

#### Scenario: Falha isolada dentro da tolerância
- **WHEN** um IP falha 2 vezes em um intervalo onde o limite é 5 falhas
- **THEN** o IP não é bloqueado e as tentativas expiram após a janela de tempo.

#### Scenario: Limpeza periódica e expurgo de falhas expiradas
- **WHEN** o loop do daemon executa ou o limite de retenção de entradas é atingido
- **THEN** o sistema executa o expurgo de registros de falhas expirados, mantendo a memória estável e contida.

### Requirement: Gatilho de banimento temporário
O sistema DEVE acionar o comando de banimento temporário no firewall com o tempo de expiração configurado (`temp_ban_secs`) assim que a contagem de falhas de um IP atingir `max_failures`.

#### Scenario: Limite de falhas atingido
- **WHEN** o IP 192.0.2.55 registra a 5ª tentativa falha dentro de 300 segundos
- **THEN** o sistema aciona o `add_ip` no set `temp_deny_ipv4` do nftables com timeout de 3600 segundos e registra no log.
