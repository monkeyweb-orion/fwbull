## ADDED Requirements

### Requirement: Limitação de taxa de logs de descarte e varredura (Log Rate Limiting)
The system SHALL compile packet drop logs and port scan logs with native nftables rate limiting (`limit rate <rate> burst <burst> packets`) according to `log_rate_limit` and `log_burst_limit` configuration parameters to prevent Log-induced Denial of Service (Log DoS).

#### Scenario: Compilação de log de pacotes descartados com limit rate
- **WHEN** `log_dropped_packets = true`, `log_rate_limit = "10/minute"` e `log_burst_limit = 5`
- **THEN** o compilador de regras gera a instrução `limit rate 10/minute burst 5 packets log prefix "<prefix>" level warn` na chain de descarte.

#### Scenario: Compilação de log de detecção de port scan com limit rate
- **WHEN** `portscan.enabled = true`, `portscan.log_rate_limit = "10/minute"` e `portscan.log_burst_limit = 5`
- **THEN** o compilador de regras gera a instrução `tcp flags syn limit rate 10/minute burst 5 packets log prefix "<prefix>" level warn` na chain de input.
