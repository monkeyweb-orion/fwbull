# Threat Intelligence Feeds Specification

## Purpose

Download, parsing e sincronização automática e periódica de listas públicas e privadas de reputação de IP (blocklists / threat intelligence feeds) diretamente em conjuntos nativos do kernel Linux via nftables.

## Requirements

### Requirement: Sincronização periódica de feeds HTTP/HTTPS
The system SHALL / O subsistema de threat intelligence DEVE baixar periodicamente listas remotas de IPs/CIDRs a partir de URLs configuradas, suportando múltiplos provedores curados de alta reputação (Spamhaus DROP/EDROP, IPsum Level 3+, CINS Army, GreenSnow, Tor Exit Nodes) e respeitando limites de timeout e intervalo configurado (`sync_interval_secs`).

#### Scenario: Download de feed do Spamhaus
- **WHEN** o worker de sincronização executa o ciclo de atualização para a URL do Spamhaus DROP
- **THEN** o arquivo é baixado via HTTP GET e encaminhado para o pipeline de parsing de CIDRs.

#### Scenario: Download de feeds consolidados
- **WHEN** o worker de sincronização executa o ciclo de atualização para os feeds habilitados na configuração
- **THEN** os arquivos remotos são baixados via HTTP GET com timeout configurado, deduplicados e consolidados em subnets únicas IPv4 e IPv6.

### Requirement: Cache local em disco para boot a frio instantâneo
The system SHALL / O subsistema de threat intelligence DEVE persistir as subnets baixadas e validadas em cache local (`/var/lib/fwbull/threat_intel.cache`). Na inicialização do daemon, o sistema MUST carregar imediatamente os sets no nftables a partir deste cache em menos de 50ms, antes de disparar qualquer requisição de rede.

#### Scenario: Inicialização com cache local existente
- **WHEN** o daemon do fwbull inicializa e encontra um arquivo de cache válido em `/var/lib/fwbull/threat_intel.cache`
- **THEN** as subnets IPv4 e IPv6 são carregadas imediatamente nos sets `threat_feed_ipv4` e `threat_feed_ipv6` do nftables sem aguardar requisições HTTP.

#### Scenario: Persistência após download bem-sucedido
- **WHEN** o worker de sincronização conclui o download e validação dos feeds habilitados
- **THEN** o fwbull grava o conjunto consolidado de subnets no arquivo de cache local de forma atômica.

### Requirement: Circuit breaker e validação de sanidade dos feeds
The system SHALL / O subsistema DEVE validar a sanidade do conteúdo baixado de cada feed. Se o download de todos os feeds falhar, retornar corpo vazio ou uma quantidade anômala de subnets (0 subnets quando o cache anterior possuía dados válidos), o sistema MUST acionar o circuit breaker, emitir um log de alerta e manter as subnets atuais no kernel sem descarregar os sets.

#### Scenario: Feed remoto corrompido ou vazio
- **WHEN** um feed configurado retorna HTTP 200 com corpo vazio ou apenas comentários sem subnets
- **THEN** o fwbull rejeita o esvaziamento do set correspondente, mantém o conjunto anterior e emite aviso em log.

### Requirement: Parsing e sanitização de formatos de listas
O parser de feeds DEVE processar linhas contendo IPs ou subnets IPv4/IPv6 em formato CIDR, ignorando linhas em branco, comentários iniciados por `#` ou `;` e texto adicional após o endereço.

#### Scenario: Linhas com anotações e comentários
- **WHEN** o feed contém `198.51.100.0/24 ; Spamhaus DROP ID 1234` e comentários com `#`
- **THEN** o parser extrai `198.51.100.0/24` como subnet válida e descarta os metadados.

### Requirement: Carga atômica em sets do nftables sem downtime
O subsistema DEVE carregar os IPs parseados nos sets `threat_feed_ipv4` e `threat_feed_ipv6` de forma atômica, substituindo os elementos anteriores sem descarregar as regras do firewall nem interromper conexões ativas.

#### Scenario: Atualização de conjunto de 50.000 IPs
- **WHEN** o novo feed é baixado e validado
- **THEN** o fwbull atualiza o set `threat_feed_ipv4` em uma única transação atômica do nftables.

### Requirement: Resiliência contra falhas de rede
Caso o download de um feed falhe por indisponibilidade de rede ou timeout, o sistema DEVE registrar um aviso e manter os elementos de IPs previamente carregados no kernel sem esvaziar os sets.

#### Scenario: Falha temporária de DNS/HTTP
- **WHEN** a URL do feed retorna erro HTTP 503 ou timeout
- **THEN** o fwbull preserva o conjunto de regras do ciclo anterior e agenda a próxima tentativa.
