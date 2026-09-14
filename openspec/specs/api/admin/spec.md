# Admin Management REST API Specification

## Purpose

Servidor REST HTTP assíncrono embutido para controle administrativo, consulta de status em tempo real, gestão de listas de banimento e recarga de regras por painéis de controle e scripts de automação.

## Requirements

### Requirement: Autenticação Bearer Token
Todas as requisições aos endpoints `/api/v1/*` DEVEM exigir o cabeçalho `Authorization: Bearer <auth_token>` quando um `auth_token` for definido na configuração, rejeitando requisições inválidas com HTTP 401 Unauthorized.

#### Scenario: Requisição sem token ou com token inválido
- **WHEN** um cliente envia `GET /api/v1/status` sem header `Authorization`
- **THEN** a API responde com código HTTP 401 e corpo JSON `{"error": "Unauthorized"}`.

### Requirement: Endpoint de status do sistema
A API DEVE responder em `GET /api/v1/status` com informações sobre uptime, versão do fwbull, contagem de regras ativas e total de IPs bloqueados.

#### Scenario: Consulta de status
- **WHEN** um cliente autenticado envia `GET /api/v1/status`
- **THEN** a resposta contém HTTP 200 com JSON contendo `version`, `uptime_seconds`, e contadores de bans.

### Requirement: Gestão de bans (Listagem, Adição e Remoção)
A API DEVE permitir listar bans ativos em `GET /api/v1/bans`, adicionar ban manual em `POST /api/v1/bans`, e remover ban em `DELETE /api/v1/bans/{ip}`.

#### Scenario: Adição de ban via REST
- **WHEN** um cliente envia `POST /api/v1/bans` com corpo `{"ip": "198.51.100.99", "duration_secs": 3600, "reason": "Painel admin ban"}`
- **THEN** o IP é adicionado aos sets de bloqueio do firewall, o evento é transmitido no `EventBus` e a API retorna HTTP 201 Created.

#### Scenario: Remoção de ban via REST
- **WHEN** um cliente envia `DELETE /api/v1/bans/198.51.100.99`
- **THEN** o IP é removido dos sets de bloqueio e a API retorna HTTP 200 OK.
