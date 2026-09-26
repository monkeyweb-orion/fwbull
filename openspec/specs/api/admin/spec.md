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

### Requirement: Standalone fwbull-api Binary and IPC Communication
The system SHALL provide a dedicated standalone binary (`fwbull-api`) that acts as an HTTP REST gateway, communicating with the core `fwbull` daemon over a UNIX Domain Socket (`/var/run/fwbull.sock`) using JSON-serialized IPC commands.

#### Scenario: Running API as decoupled service
- **WHEN** the `fwbull-api` service starts
- **THEN** it binds to the configured HTTP address (`bind_addr`), connects to the `fwbull` daemon IPC socket, and processes client requests by delegating operations to the core daemon.

#### Scenario: Behavior when fwbull daemon is unreachable
- **WHEN** a client sends a request to the API but the `fwbull` daemon is stopped or the IPC socket is unresponsive
- **THEN** the API responds with HTTP 503 Service Unavailable and a descriptive JSON error without panicking.

### Requirement: Timeout de conexões e proteção Slowloris na API Admin
The system SHALL apply connection read and write timeouts on incoming client connections in the embedded Admin Management API server, preventing slow or incomplete requests from holding sockets open indefinitely (Slowloris DoS).

#### Scenario: Timeout de leitura em requisição incompleta
- **WHEN** um cliente abre conexão TCP com a porta da API admin mas não envia os cabeçalhos HTTP completos dentro da janela de timeout
- **THEN** a conexão é encerrada e os recursos de socket são liberados sem bloquear o servidor.

#### Scenario: Atendimento de requisições normais dentro do timeout
- **WHEN** um cliente envia uma requisição HTTP válida e completa dentro do tempo limite
- **THEN** a API processa e responde normalmente ao cliente.

### Requirement: Validação de token em tempo constante e proteção de origem
The system SHALL / A API admin DEVE validar tokens de autenticação Bearer utilizando comparação de tempo constante para prevenir ataques de canal lateral (timing attacks), e MUST NOT expor cabeçalhos CORS permissivos indiscriminadamente em instâncias locais ou desautenticadas.

#### Scenario: Avaliação de token em tempo constante
- **WHEN** uma requisição chega com token Bearer incorreto
- **THEN** a verificação do token é executada em tempo constante independente de quantos caracteres coincidam com o segredo esperado, respondendo com HTTP 401 Unauthorized.

#### Scenario: Formatação de resposta HTTP sem line-folding inválido
- **WHEN** a API responde a uma requisição HTTP
- **THEN** os cabeçalhos de resposta são delimitados por `\r\n` estritos sem espaços de recuo na linha subsequente, mantendo conformidade com a especificação HTTP/1.1 (RFC 7230).

