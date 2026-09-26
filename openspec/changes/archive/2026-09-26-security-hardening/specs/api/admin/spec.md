## ADDED Requirements

### Requirement: Validação de token em tempo constante e proteção de origem
The system SHALL / A API admin DEVE validar tokens de autenticação Bearer utilizando comparação de tempo constante para prevenir ataques de canal lateral (timing attacks), e MUST NOT expor cabeçalhos CORS permissivos indiscriminadamente em instâncias locais ou desautenticadas.

#### Scenario: Avaliação de token em tempo constante
- **WHEN** uma requisição chega com token Bearer incorreto
- **THEN** a verificação do token é executada em tempo constante independente de quantos caracteres coincidam com o segredo esperado, respondendo com HTTP 401 Unauthorized.

#### Scenario: Formatação de resposta HTTP sem line-folding inválido
- **WHEN** a API responde a uma requisição HTTP
- **THEN** os cabeçalhos de resposta são delimitados por `\r\n` estritos sem espaços de recuo na linha subsequente, mantendo conformidade com a especificação HTTP/1.1 (RFC 7230).
