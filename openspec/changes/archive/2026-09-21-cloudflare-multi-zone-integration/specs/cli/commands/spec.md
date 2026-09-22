## ADDED Requirements

### Requirement: Subcomando de gerenciamento Cloudflare
O sistema DEVE / The system SHALL fornecer o subcomando `fwbull cloudflare` com ações de verificação de status (`status`), teste de credenciais e conectividade (`test`), listagem de regras ativas na borda (`list-rules`) e purga de regras criadas pelo fwbull (`purge`).

#### Scenario: Consulta de status da integração Cloudflare
- **WHEN** o operador executa `fwbull cloudflare status`
- **THEN** o sistema exibe o status de ativação, o modo configurado, as contas e zonas cadastradas e o total de regras persistidas no estado local.

#### Scenario: Teste de conectividade e permissões da API Cloudflare
- **WHEN** o operador executa `fwbull cloudflare test`
- **THEN** o sistema valida o token contra a API da Cloudflare e relata se as permissões de Firewall nas zonas/conta estão operacionais.

#### Scenario: Purga emergencial de regras da borda
- **WHEN** o operador executa `fwbull cloudflare purge` com confirmação
- **THEN** o sistema envia requisições de deleção para todos os `rule_id`s registrados no arquivo de estado local e limpa o estado.
