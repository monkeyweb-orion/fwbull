## ADDED Requirements

### Requirement: Timeout de conexões e proteção Slowloris na API Admin
The system SHALL apply connection read and write timeouts on incoming client connections in the embedded Admin Management API server, preventing slow or incomplete requests from holding sockets open indefinitely (Slowloris DoS).

#### Scenario: Timeout de leitura em requisição incompleta
- **WHEN** um cliente abre conexão TCP com a porta da API admin mas não envia os cabeçalhos HTTP completos dentro da janela de timeout
- **THEN** a conexão é encerrada e os recursos de socket são liberados sem bloquear o servidor.

#### Scenario: Atendimento de requisições normais dentro do timeout
- **WHEN** um cliente envia uma requisição HTTP válida e completa dentro do tempo limite
- **THEN** a API processa e responde normalmente ao cliente.
