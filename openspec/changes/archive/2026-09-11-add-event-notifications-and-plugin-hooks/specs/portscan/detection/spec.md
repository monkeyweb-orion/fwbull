## MODIFIED Requirements

### Requirement: Banimento temporário preventivo por port scan
O sistema DEVE acionar o banimento temporário no set `temp_deny_ipv4` / `temp_deny_ipv6` assim que um IP atingir o limite de varredura (`max_scans`) e emitir evento `portscan` no barramento central de eventos.

#### Scenario: Limite de port scan atingido
- **WHEN** um IP toca 3 portas fechadas dentro de 60 segundos
- **THEN** o sistema aplica banimento preventivo por 7200 segundos (2 horas), grava no log de alerta e publica o evento de portscan para notificação externa.
