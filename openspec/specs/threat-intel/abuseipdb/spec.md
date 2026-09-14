# AbuseIPDB Integration Specification

## Purpose

Integração com a API do AbuseIPDB para enriquecimento de reputação de endereços IP maliciosos e submissão automatizada de relatórios de ataques detectados pelo LFD e portscan.

## Requirements

### Requirement: Consulta de reputação de IP (Check IP)
O cliente AbuseIPDB DEVE fornecer método assíncrono para consultar o score de abuso e quantidade de reportes de um IP junto aos servidores da API v2 do AbuseIPDB.

#### Scenario: Consulta de IP suspeito
- **WHEN** uma consulta de reputação é solicitada para o IP `198.51.100.25`
- **THEN** a API retorna o `abuseConfidenceScore`, total de relatórios e país de origem.

### Requirement: Auto-report de bans do LFD
Quando `auto_report = true` e uma `api_key` válida estiver configurada, o fwbull DEVE submeter automaticamente um relatório de abuso à API do AbuseIPDB contendo o IP infrator, as categorias de ataque aplicáveis (ex: 18=Brute-Force, 14=Port-Scan, 21=SSH) e o comentário detalhado do evento.

#### Scenario: Submissão de relatório após ban permanente
- **WHEN** um IP atinge o limite de escalação permanente no serviço SSH
- **THEN** o fwbull envia uma requisição POST para a API do AbuseIPDB com categorias `[18, 22]` e a mensagem do log.
