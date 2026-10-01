## Purpose

Interface de linha de comando ergonômica e interativa (`fwbull-report`) para operadores inspecionarem, pré-visualizarem, testarem a entrega e dispararem relatórios do firewall diretamente no terminal.

## ADDED Requirements

### Requirement: Pré-visualização ergonômica de relatórios no terminal (`preview` / `generate`)
The system SHALL provide a `preview` (ou `generate`) subcommand in the `fwbull-report` CLI to compile and display the firewall report directly to the terminal stdout using ANSI colors, structured box-drawing tables, and visual highlights, with optional output format selection (`--format terminal|html|json|markdown`).

#### Scenario: Visualização padrão de relatório no terminal
- **WHEN** o operador executa `fwbull-report preview --period weekly`
- **THEN** o relatório da última semana é renderizado no terminal com cabeçalhos estilizados, caixas delimitadoras e seções coloridas para ameaças, bloqueios, tráfego e integridade.

#### Scenario: Exportação para arquivo HTML ou JSON
- **WHEN** o operador executa `fwbull-report preview --period monthly --format html -o /tmp/relatorio.html`
- **THEN** o sistema gera o arquivo HTML estático formatado pronto para inspeção em navegador sem disparar envio de e-mail.

### Requirement: Teste interativo e diagnóstico assistido de e-mail (`test-email`)
The system SHALL provide a `test-email` subcommand that verifies configuration parameters, performs step-by-step connection diagnostics to the configured SMTP server or sendmail binary, and sends an immediate test message with real-time visual progress checkmarks.

#### Scenario: Teste bem-sucedido de conectividade SMTP
- **WHEN** o operador executa `fwbull-report test-email --to admin@empresa.com`
- **THEN** o sistema exibe passo a passo no terminal:
  - `✔ Resolução DNS do servidor SMTP`
  - `✔ Conexão TCP na porta configurada`
  - `✔ Negociação de criptografia TLS / STARTTLS`
  - `✔ Autenticação de usuário e senha`
  - `✔ Envio da mensagem de teste para admin@empresa.com concluído com sucesso`

#### Scenario: Diagnóstico de falha de autenticação com sugestão acionável
- **WHEN** o operador executa `test-email` e as credenciais são rejeitadas pelo servidor SMTP
- **THEN** o sistema indica falha no passo de autenticação, exibe a mensagem de erro retornada pelo servidor e sugere revisar o usuário e senha na seção `[reports.smtp]` do arquivo `fwbull.toml`.

### Requirement: Disparo manual sob demanda com suporte a dry-run (`send`)
The system SHALL provide a `send` subcommand enabling operators to trigger report delivery immediately to custom recipients or predefined periods, supporting a `--dry-run` flag to validate execution without transmitting messages.

#### Scenario: Disparo manual de relatório para e-mail específico
- **WHEN** o operador executa `fwbull-report send --period daily --to security@empresa.com`
- **THEN** o sistema compila o relatório diário e despacha a mensagem imediatamente para o destinatário informado.

#### Scenario: Execução em modo dry-run
- **WHEN** o operador executa `fwbull-report send --period weekly --dry-run`
- **THEN** o sistema compila o relatório, lista quais destinatários receberiam a mensagem, exibe o assunto e tamanho do envelope e conclui sem efetuar a transmissão de rede.

### Requirement: Disparo automatizado por periodicidade (`dispatch`)
The system SHALL provide a `dispatch` subcommand taking a mandatory `--period <daily|weekly|monthly|semi-annual|annual>` argument, designed for invocation by systemd timers or cron jobs, which evaluates configured recipients for that period, compiles the report and dispatches it.

#### Scenario: Disparo periódico agendado
- **WHEN** o comando `fwbull-report dispatch --period daily` é executado por um timer do systemd
- **THEN** o sistema consulta os destinatários habilitados para a periodicidade diária no `fwbull.toml`, despacha os e-mails e atualiza o arquivo de estado de último envio.

### Requirement: Consulta de estado e agendamentos (`status`)
The system SHALL provide a `status` subcommand that outputs a formatted summary of configured reporting periods, active recipients, delivery backend details (SMTP host ou Sendmail), and the timestamp and result of the most recent dispatch for each period.

#### Scenario: Exibição do estado dos relatórios
- **WHEN** o operador executa `fwbull-report status`
- **THEN** o sistema exibe uma tabela resumindo as periodicidades configuradas, quantidade de destinatários associados, último envio efetuado e status do agendador.
