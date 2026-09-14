## Context

O **fwbull** bloqueia conexões indesejadas a partir de regras locais (portas), detecções de log do LFD, varreduras de porta e eventos de cluster mesh. A inclusão de **Threat Intelligence** e **Feeds Dinâmicos de Blocklists** permite que o firewall antecipe ameaças massivas da internet, bloqueando antecipadamente redes inteiras de spammers e atacantes conhecidos com $O(1)$ de busca no kernel Linux.

## Goals / Non-Goals

**Goals:**
- Prover download assíncrono e parsing de listas remotas de IPs/CIDRs em múltiplos formatos (Spamhaus DROP/EDROP, FireHOL, Tor Exit Nodes, Blocklist.de, URLs customizadas).
- Atualizar atomicamente os sets `threat_feed_ipv4` e `threat_feed_ipv6` (com `flags interval`) no nftables sem reinicialização do firewall e sem perda de pacotes.
- Implementar cliente de integração com a API v2 do AbuseIPDB para verificação de score e reporte automatizado de incidentes (`auto_report`).
- Exportar métricas de feeds e relatórios para o `MetricsRegistry` e Prometheus.
- Configuração clara em `[threat_intel]` no `fwbull.toml`.

**Non-Goals:**
- Executar inspeção profunda de pacotes L7 (DPI/assinaturas Snort) nesta fase; os feeds atuam na camada de rede (L3/L4) descartando pacotes antes do processamento de sockets.

## Decisions

### 1. Sets Dedicados de Threat Feed no `nftables`
- **Decisão**: Criar na tabela `inet fwbull` dois novos sets nativos com suporte a intervalos de subnets:
  ```
  set threat_feed_ipv4 {
      type ipv4_addr
      flags interval
      comment "Dynamic Threat Intelligence Blocklist IPv4"
  }
  set threat_feed_ipv6 {
      type ipv6_addr
      flags interval
      comment "Dynamic Threat Intelligence Blocklist IPv6"
  }
  ```
- **Regra na Chain de Input**:
  ```
  ip saddr @threat_feed_ipv4 drop
  ip6 saddr @threat_feed_ipv6 drop
  ```
- **Racional**: Avaliação prévia na chain `input` descarta imediatamente pacotes maliciosos antes mesmo de verificar portas abertas ou acionar o LFD.

### 2. Sincronizador Assíncrono (`FeedSyncWorker`)
- **Decisão**: Utilizar `reqwest` com timeout configurável (default 15s) e parse streaming linha a linha.
- **Parsing**:
  - Suporta formatos: `IP/CIDR`, `IP/CIDR ; comment`, `IP # comment`.
  - Separação automática entre IPv4 e IPv6.
- **Substituição Atômica**:
  - Gera arquivo de script temporário nftables:
    ```
    flush set inet fwbull threat_feed_ipv4
    add element inet fwbull threat_feed_ipv4 { 198.51.100.0/24, 203.0.113.0/24, ... }
    ```
  - Executa `nft -f` para aplicar a transação atomicamente em nanossegundos no kernel.

### 3. Cliente AbuseIPDB (`AbuseIpDbClient`)
- **Decisão**: Cliente REST assíncrono em `src/threat_intel/abuseipdb.rs` utilizando `reqwest` com cabeçalho `Key: <api_key>` e `Accept: application/json`.
- **Endpoint Check**: `GET https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90`
- **Endpoint Report**: `POST https://api.abuseipdb.com/api/v2/report` com payload JSON `{ "ip": "...", "categories": "18,22", "comment": "..." }`
- **Auto-Report Hook**: Integrado ao subscriber do `EventBus` para eventos `PermanentBan` ou `TempBan` quando `auto_report = true`.

### 4. Estrutura de Configuração `[threat_intel]`
```toml
[threat_intel]
enabled = false
sync_interval_secs = 43200 # 12 hours
download_timeout_secs = 15

# Feeds de blocklist
feeds = [
    { name = "spamhaus-drop", url = "https://www.spamhaus.org/drop/drop.txt", enabled = true },
    { name = "spamhaus-edrop", url = "https://www.spamhaus.org/drop/edrop.txt", enabled = true },
    { name = "tor-exit-nodes", url = "https://check.torproject.org/torbulkexitlist", enabled = false },
]

# Integração AbuseIPDB
[threat_intel.abuseipdb]
enabled = false
api_key = ""
auto_report = false
confidence_threshold = 75
```

## Risks / Trade-offs

- **[Risco] Blocklists muito extensas (ex: 500k+ CIDRs) aumentando o consumo de memória do kernel**:
  - *Mitigação*: Sets `nftables` com `flags interval` são árvores balanceadas de alta eficiência, consumindo poucos kilobytes por milhar de regras.
- **[Risco] Bloqueio acidental de IPs em whitelist (falso positivo no feed)**:
  - *Mitigação*: A regra `ip saddr @allow_ipv4 accept` é avaliada antes da regra de `@threat_feed_ipv4` na chain `input`, garantindo que a whitelist do administrador tenha precedência absoluta.
