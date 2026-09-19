## MODIFIED Requirements

### Requirement: Janela deslizante de contagem de falhas
The system SHALL record failure attempts per IP address within a sliding time window (`failure_window_secs`), and MUST prune expired failure entries periodically and when capacity thresholds are reached to prevent unbounded memory growth under distributed attacks.

#### Scenario: Falha isolada dentro da tolerância
- **WHEN** um IP falha 2 vezes em um intervalo onde o limite é 5 falhas
- **THEN** o IP não é bloqueado e as tentativas expiram após a janela de tempo.

#### Scenario: Limpeza periódica e expurgo de falhas expiradas
- **WHEN** o loop do daemon executa ou o limite de retenção de entradas é atingido
- **THEN** o sistema executa o expurgo de registros de falhas expirados, mantendo a memória estável e contida.
