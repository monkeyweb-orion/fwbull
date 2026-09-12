## Purpose

Identifica tentativas de conexões a portas fechadas do servidor e aciona banimento preventivo no firewall.

## Requirements

### Requirement: Detecção de tentativas de varredura de portas fechadas
O sistema DEVE processar registros de pacotes descartados em portas não abertas (`fwbull-scan: `) e contabilizar eventos por IP de origem em uma janela deslizante (`scan_window_secs`).

#### Scenario: Atacante varrendo múltiplas portas fechadas
- **WHEN** um IP desconhecido tenta conexões consecutivas a portas como 23 (Telnet), 3389 (RDP) ou 8080 (fechadas)
- **THEN** o detector extrai o IP da mensagem de log do kernel e registra a contagem de scan.

### Requirement: Banimento temporário preventivo por port scan
O sistema DEVE acionar o banimento temporário no set `temp_deny_ipv4` / `temp_deny_ipv6` assim que um IP atingir o limite de varredura (`max_scans`) e emitir evento `portscan` no barramento central de eventos.

#### Scenario: Limite de port scan atingido
- **WHEN** um IP toca 3 portas fechadas dentro de 60 segundos
- **THEN** o sistema aplica banimento preventivo por 7200 segundos (2 horas), grava no log de alerta e publica o evento de portscan para notificação externa.
