## Purpose

Identifica infratores que sofrem repetidos banimentos temporários e os promove automaticamente para a lista de bloqueio permanente.

## Requirements

### Requirement: Escalação automática para bloqueio permanente
O sistema DEVE contabilizar a quantidade de banimentos temporários de cada IP e, ao atingir a quantidade configurada (`perm_block_count`) dentro de um intervalo (`perm_block_window_secs`), adicionar o IP permanentemente à `deny_ipv4` / `deny_ipv6` e emitir evento de escalação no barramento de eventos.

#### Scenario: Atacante reincidente banido múltiplas vezes
- **WHEN** um mesmo IP é banido temporariamente 4 vezes dentro de um período de 24 horas
- **THEN** o sistema adiciona o IP à lista permanente de negação (`deny_ipv4`), remove dos bloqueios temporários, notifica no log e publica o evento `permanent_ban` no barramento de eventos.
