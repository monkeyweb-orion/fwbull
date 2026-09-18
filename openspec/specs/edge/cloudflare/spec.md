# Cloudflare Edge WAF Integration Specification

## Purpose

Integração com a API v4 da Cloudflare para bloqueio de endereços IP maliciosos diretamente na borda (Edge / IP Access Rules / Custom WAF Rules), impedindo que o tráfego ofensivo atinja a infraestrutura de origem.

## Requirements

### Requirement: Sincronização de bans com a API Cloudflare
Quando ativado (`[cloudflare.enabled = true]`), o fwbull DEVE enviar requisições de criação de regras de acesso (IP Access Rules) à API da Cloudflare para cada evento de banimento (temporário ou permanente) gerado pelo LFD ou portscan.

#### Scenario: Banimento de atacante com token de API
- **WHEN** um ban é registrado para o IP `203.0.113.88` e o `api_token` está configurado
- **THEN** o fwbull envia `POST /client/v4/zones/{zone_id}/firewall/access_rules/rules` com `mode: "block"` e autenticação Bearer.

### Requirement: Desbloqueio e limpeza de regras expiradas
O subsistema DEVE rastrear os identificadores (`rule_id`) retornados pela Cloudflare para permitir a remoção (`DELETE`) da regra quando o ban temporário expirar ou for removido manualmente.

#### Scenario: Expiração de ban temporário
- **WHEN** o ban temporário do IP expira no fwbull
- **THEN** o worker envia `DELETE /client/v4/zones/{zone_id}/firewall/access_rules/rules/{rule_id}` para a Cloudflare.

### Requirement: Resiliência e não-bloqueio local
Falhas de autenticação, rate-limit ou indisponibilidade na API da Cloudflare NÃO DEVEM interromper nem atrasar a aplicação das regras locais no kernel (`nftables`).

#### Scenario: Falha de conectividade ou resposta 5xx da Cloudflare
- **WHEN** uma chamada de API da Cloudflare falha por erro de rede ou timeout
- **THEN** o fwbull registra o erro em log como aviso e mantém as regras locais no nftables ativas normalmente.

