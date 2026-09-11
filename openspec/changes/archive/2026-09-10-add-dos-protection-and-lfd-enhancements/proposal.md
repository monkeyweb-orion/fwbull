## Why

Servidores em produção na internet sofrem constantes tentativas de DoS (Denial of Service), saturação por SYN Flood, ataques de força bruta distribuída e conexões concorrentes abusivas. O CSF combate isso com `SYNFLOOD`, `CONNLIMIT`, `PORTFLOOD`, rate limits de ICMP e listas de exceção (`csf.ignore`).

Esta mudança introduz esses recursos no **`fwbull`**, gerando regras nativas e atômicas no **`nftables`** (executadas 100% no kernel sem sobrecarga de CPU/memória) e aprimorando o LFD com **Ignore List** (para evitar banimento acidental de administradores e serviços críticos) e **escalação para banimento permanente** (`LF_PERMBLOCK`).

## What Changes

- **Proteções Anti-DoS Nativas no Nftables (`src/firewall/ruleset.rs`)**:
  - **SYN Flood Protection (`synflood`)**: Rate limit de pacotes TCP SYN (ex: `limit rate over 100/second burst 150 packets drop`).
  - **Connection Limit (`connlimit`)**: Limite de conexões simultâneas por IP em portas específicas (ex: máx. 30 conexões por IP na porta 80/443 via `ct count over 30 drop`).
  - **Port Flood Protection (`portflood`)**: Limite de taxa de novas conexões por IP em janela de tempo (ex: porta 22 máx. 5 conexões por 300s via nftables meter/rate).
  - **ICMP Rate Limit (`icmp_rate`)**: Limite de requisições de ping (ex: `limit rate 1/second accept`).
- **Aprimoramentos no LFD (`src/lfd/` & `src/config/`)**:
  - **Ignore List (`ignore_ips`)**: Lista de IPs/CIDRs que o LFD nunca bloqueia (administrador, gateways, DNS confiáveis).
  - **Escalação para Ban Permanente (`perm_block`)**: Banir permanentemente IPs que acumularem $N$ bans temporários dentro de um intervalo de tempo configurável (ex: 4 bans temporários em 24h = ban permanente).
  - **Sensores Web & Mail Adicionais**: Detecção de 404 scanning no Nginx/Apache e falhas de login em Dovecot/Postfix.
- **Configuração Declarativa TOML (`fwbull.toml`)**:
  - Seções `[synflood]`, `[connlimit]`, `[portflood]`, `[icmp]` e expansão de `[lfd]`.

## Capabilities

### New Capabilities
- `firewall/dos-protection`: Mitigação nativa no kernel de SYN floods, ICMP floods, abusos de conexões concorrentes e flood de portas.
- `lfd/ignore-list`: Proteção contra falso-positivos e auto-ban de endereços confiáveis.
- `lfd/escalation`: Escalação automática de infratores reincidentes para a lista de bloqueio permanente.

### Modified Capabilities
- `firewall/ruleset`: Incorporação de regras de rate limiting, meters e contadores de conexão no ruleset gerado.

## Impact

- **Segurança**: Resiliência contra DoS volumétrico e ataques de saturação de conexões.
- **Performance**: Zero impacto em user-space, regras avaliadas direto no kernel Linux via `nftables`.
