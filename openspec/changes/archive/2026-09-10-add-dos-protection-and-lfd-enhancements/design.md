## Context

Implementação de proteções de negação de serviço (DoS / SYN Flood / Connlimit / Portflood / ICMP Rate) inspiradas no CSF com execução nativa em `nftables`, além de ignore list e escalação de bans no LFD.

## Goals / Non-Goals

**Goals:**
- Tradução de políticas de DoS (`SYNFLOOD`, `CONNLIMIT`, `PORTFLOOD`, `ICMP_RATE`) em primitivas nativas do `nftables` (`limit rate`, `ct count`, `meter`).
- Suporte a `ignore_ips` e arquivos externos `ignore.list` no LFD para imunizar IPs de administradores e monitoramento.
- Módulo `src/lfd/escalation.rs` para promover reincidentes de bans temporários para ban permanente.
- Adição de sensores regex para Nginx/Apache (404/403 abuse) e Mail (Postfix/Dovecot).

**Non-Goals:**
- Integração com hardware de mitigação BGP/Anycast externo.

## Decisions

### 1. SYN Flood e Connlimit no Nftables
- **SYN Flood**: `tcp flags syn / fin,syn,rst,ack syn limit rate over 100/second burst 150 packets drop`
- **Connlimit**: `tcp dport { 80, 443 } ct count over 30 drop`
- **Portflood**: Uso de `meter` com rate limit dinâmico por IP de origem no kernel.
