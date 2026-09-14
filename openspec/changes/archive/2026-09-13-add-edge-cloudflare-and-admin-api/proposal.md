# Proposal: Web Edge, Cloudflare & Reverse Proxy Integration + Admin REST API

## Why

Servidores modernos de hospedagem web e aplicações corporativas operam frequentemente atrás de proxies reversos (como Nginx, HAProxy, Envoy) e redes de borda / CDN (especialmente Cloudflare). 
1. **Edge Protection (Cloudflare WAF Sync):** Quando o `fwbull` detecta um ataque no servidor de origem (como SSH brute force, exploit probing no Nginx ou port scan), bloquear no kernel local ainda permite que o tráfego HTTP malicioso consuma banda da borda ou tente atingir outros serviços do mesmo domínio. A sincronização automática de bans com a API da Cloudflare (IP Access Rules / Firewall Rules) mitiga o ataque diretamente na borda (Edge), poupando recursos do servidor de origem.
2. **Reverse Proxy & Header Log Parsing:** Suporte aprimorado para servidores web atrás de proxy reverso (`X-Forwarded-For`, `CF-Connecting-IP`, `X-Real-IP`) com definição de proxies confiáveis (`trusted_proxies`) para prevenir spoofing de cabeçalhos.
3. **Admin Management REST API:** Painéis de controle de hospedagem (como Cockpit, cPanel, DirectAdmin, ou UIs customizadas) necessitam de uma interface programática segura (HTTP REST com Bearer Token e/ou Unix Domain Socket) para consultar status, listar bans ativos, aplicar bans/unbans sob demanda e recarregar regras em tempo real sem depender de chamadas shell `sudo fwbull ...`.

## What Changes

1. **Cloudflare Integration Subsystem (`src/edge/cloudflare.rs`, `src/edge/reporter.rs`, `src/edge/mod.rs`):**
   - Configuração `[cloudflare]` com suporte a `api_token` ou `api_key` + `email`, `zone_id` ou `account_id`, e modo de ação (`block`, `challenge`, `js_challenge`).
   - Assinante do `EventBus` que submete bans de IP à Cloudflare Edge API e descarrega regras expiradas.
2. **Admin REST API Server (`src/api/`):**
   - Servidor HTTP assíncrono embutido (`[api]` com `bind_addr = "127.0.0.1:8080"` ou Unix socket, `auth_token`).
   - Endpoints:
     - `GET /api/v1/status`: Uptime, versão, contagem de regras e métricas gerais.
     - `GET /api/v1/bans`: Lista de bans temporários e permanentes com tempo restante e motivo.
     - `POST /api/v1/bans`: Adicionar ban manual (`{"ip": "...", "duration_secs": 3600, "reason": "..."}`).
     - `DELETE /api/v1/bans/{ip}`: Remover ban de IP imediatamente.
     - `POST /api/v1/reload`: Recarga de regras e configuração.
3. **Configuração, Documentação e Testes:**
   - Adição das seções `[cloudflare]` e `[api]` em `src/config/mod.rs`, `fwbull.toml`, `docs/03-configuration.md`, e manpages `man/fwbull.toml.5`.
   - Testes unitários para serialização de payloads da Cloudflare API, rotas HTTP da API REST administrativa com autenticação Bearer, e proteção contra tokens inválidos.

## Capabilities

### New Capabilities
- `edge/cloudflare`: Sincronização automatizada de bloqueios na borda via Cloudflare IP Access Rules API.
- `api/admin`: Interface REST autenticada para consulta de telemetria, gerenciamento de bans e operações do firewall.

## Impact

- Zero dependências adicionais pesadas (reaproveita `reqwest`, `serde_json`, `tokio`, `hyper`/mini-http router).
- Operação 100% resiliente: falhas na API da Cloudflare não afetam os bloqueios no kernel local `nftables`.
