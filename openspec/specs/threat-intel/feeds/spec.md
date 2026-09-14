# Threat Intelligence Feeds Specification

## Purpose

Download, parsing e sincronização automática e periódica de listas públicas e privadas de reputação de IP (blocklists / threat intelligence feeds) diretamente em conjuntos nativos do kernel Linux via nftables.

## Requirements

### Requirement: Sincronização periódica de feeds HTTP/HTTPS
O subsistema de threat intelligence DEVE baixar periodicamente listas remotas de IPs/CIDRs a partir de URLs configuradas, respeitando limites de timeout e intervalo configurado (`sync_interval_secs`).

#### Scenario: Download de feed do Spamhaus
- **WHEN** o worker de sincronização executa o ciclo de atualização para a URL do Spamhaus DROP
- **THEN** o arquivo é baixado via HTTP GET e encaminhado para o pipeline de parsing de CIDRs.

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
