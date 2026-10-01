## ADDED Requirements

### Requirement: Subcomando de relatórios no CLI principal (`report`)
The system SHALL provide the `fwbull report` subcommand as an integrated convenience wrapper delegating arguments and actions directly to the `fwbull-report` engine, allowing operators to preview, test, send, and check the status of reports without switching commands.

#### Scenario: Execução de prévia via CLI principal
- **WHEN** o operador executa `fwbull report preview --period daily`
- **THEN** o sistema executa a rotina de pré-visualização de relatório delegando para o motor de relatórios e exibindo o resumo formatado no terminal.

#### Scenario: Teste de e-mail via CLI principal
- **WHEN** o operador executa `fwbull report test-email --to admin@empresa.com`
- **THEN** o sistema dispara o fluxo de diagnóstico e envio de teste de e-mail com feedback visual no terminal.

### Requirement: Binário dedicado de relatórios do firewall (fwbull-report)
The system SHALL provide the dedicated `fwbull-report` binary offering a standalone CLI interface for report generation, template rendering, and delivery dispatching, decoupling email generation and network transmission from the core packet-filtering firewall process.

#### Scenario: Invocação direta do binário dedicado
- **WHEN** o administrador ou um script do sistema executa `/usr/sbin/fwbull-report status`
- **THEN** o comando executa de forma autônoma sem interferir na operação do daemon `fwbull`.
