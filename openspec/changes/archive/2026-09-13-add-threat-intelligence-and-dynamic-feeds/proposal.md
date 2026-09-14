## Why

Servidores expostos à internet pública sofrem milhares de tentativas de ataque diárias originadas de botnets conhecidas, redes de spam, scanners de vulnerabilidade e nós maliciosos catalogados por projetos comunitários de segurança. Bloquear atacantes apenas reativamente (após errarem senhas) deixa os serviços vulneráveis a exploits de dia zero e consome recursos de CPU do host.

Esta mudança introduz um subsistema de **Threat Intelligence & Feeds Dinâmicos de Blocklists** no `fwbull`. O daemon passa a baixar, parsear e injetar periodicamente blocos de IPs maliciosos diretamente em conjuntos nativos do `nftables` com $O(1)$ de busca e zero downtime, além de viabilizar enriquecimento de reputação e auto-report via API do **AbuseIPDB**.

## What Changes

- **Nova Seção de Configuração `[threat_intel]`**:
  - `enabled = true`, intervalo de sincronização (`sync_interval_secs`, ex: 43200 = 12h), timeout de download e catálogo de feeds configuráveis.
  - Suporte a feeds pré-definidos (Spamhaus DROP/EDROP, FireHOL, Tor Exit Nodes) e URLs customizadas HTTP/HTTPS.
- **Worker Assíncrono de Sincronização de Feeds (`FeedSyncWorker`)**:
  - Download periódico com suporte a compressão e caching HTTP (`ETag` / `If-Modified-Since`).
  - Parser robusto de CIDRs e IPs IPv4/IPv6 ignorando comentários (`#`, `;`) e metadados.
  - Atualização atômica de sets dedicados `threat_feed_ipv4` e `threat_feed_ipv6` no `nftables` via `nft -f` / transação Netlink.
- **Integração com API AbuseIPDB (`AbuseIpDbClient`)**:
  - Verificação de score de reputação do IP (`check-ip`) sob demanda.
  - Auto-report opcional de IPs banidos pelo LFD com categorização padrão de abuso (SSH brute force, port scan, web exploit).
- **Métricas & Eventos de Threat Intel**:
  - Integração no `MetricsRegistry` (`fwbull_threat_feed_ips_total`, `fwbull_threat_feed_sync_success_total`, `fwbull_abuseipdb_reports_total`).

## Capabilities

### New Capabilities
- `threat-intel/feeds`: Download, parsing e sincronização atômica de blocklists externas em sets do `nftables`.
- `threat-intel/abuseipdb`: Cliente API para verificação de reputação e reporte de incidentes ao AbuseIPDB.

### Modified Capabilities
- `firewall/ruleset`: Inclusão dos sets `threat_feed_ipv4` e `threat_feed_ipv6` na chain de entrada com descarte precoce de tráfego.

## Impact

- Adição do módulo `src/threat_intel/` com workers de feed e cliente AbuseIPDB.
- Atualização do `src/firewall/ruleset.rs` para incluir as regras de descarte na chain `input`.
- Extensão do `src/config/mod.rs` com `ThreatIntelConfig` e `FeedConfig`.
- Zero impacto no tempo de inicialização do firewall caso os feeds estejam desabilitados ou offline (fallback gracioso em caso de falha de rede).
