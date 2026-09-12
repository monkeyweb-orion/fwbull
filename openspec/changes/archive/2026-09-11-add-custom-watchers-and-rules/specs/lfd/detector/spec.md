## ADDED Requirements

### Requirement: Suporte a regras de regex customizadas configuráveis
O detector LFD DEVE permitir a injeção e avaliação de regras de expressões regulares customizadas definidas pelo usuário na configuração TOML, extraindo o endereço IP atacante através do grupo de captura nomeado `(?P<ip>...)` ou `(?<ip>...)`.

#### Scenario: Detecção via regra de regex customizada de servidor Web
- **WHEN** uma linha de log corresponde a uma regex customizada configurada contendo `(?P<ip>...)` (ex: tentativa de acesso ao `wp-login.php` ou `/xmlrpc.php`)
- **THEN** o detector extrai o IP capturado e despacha um evento de falha associado ao nome da regra customizada.
