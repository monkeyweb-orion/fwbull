## Why

Administradores de servidores e equipes de segurança necessitam de visibilidade contínua sobre as atividades e defesas do firewall sem precisar inspecionar logs ou executar comandos manualmente todos os dias. Atualmente, o `fwbull` registra incidentes, métricas e bloqueios, mas carece de um mecanismo automatizado para consolidar e distribuir relatórios periódicos (diários, semanais, mensais, semestrais e anuais) para destinatários designados.

Além disso, para o operador no dia a dia, é essencial contar com uma ferramenta dedicada de linha de comando com **experiência de terminal de primeiro nível (CLI amigável)**, que permita pré-visualizar relatórios formatados em cores no terminal, validar configurações de envio (SMTP/Sendmail) e disparar relatórios sob demanda com clareza visual e diagnósticos imediatos.

## What Changes

- **Nova ferramenta dedicada de CLI (`fwbull-report`)**:
  - Binário independente (`src/bin/fwbull-report.rs` / `usr/sbin/fwbull-report`), seguindo a mesma arquitetura modular de `fwbulltop` e `fwbull-api`.
  - Subcomandos com experiência de usuário agradável e intuitiva:
    - `generate` (ou `preview`): renderiza o relatório diretamente no terminal com tabelas UTF-8 estilizadas, cores ANSI e resumos estatísticos, com suporte a exportação para `--format terminal|html|json|markdown`.
    - `send`: compila e envia um relatório sob demanda para um ou mais e-mails informados (`--to email@empresa.com`, `--period weekly`, `--dry-run`).
    - `test-email`: testa a conectividade SMTP ou envio local (sendmail), exibindo passo a passo com feedback visual (`✔ Resolução DNS`, `✔ Conexão TLS`, `✔ Autenticação`, `✔ Mensagem entregue`).
    - `dispatch`: executa a rotina agendada conforme configurado no `fwbull.toml` para o período solicitado (utilizado por timers do systemd ou cron).
    - `status`: exibe a lista de periodicidades configuradas, destinatários ativos, último envio e status de saúde do despachante.
  - Integração no CLI principal (`fwbull report ...`) como alias/wrapper de conveniência.
- **Configuração de Relatórios (`[reports]`) no `fwbull.toml`**:
  - Suporte a configuração de entrega de e-mail (`smtp` e `sendmail`).
  - Definição flexível de destinatários (nomes e e-mails) vinculados a periodicidades: `daily`, `weekly`, `monthly`, `semi-annual` e `annual`.
  - Filtros de seções a incluir no relatório (resumo de bans, LFD, portscans, tráfego nftables, threat intel, integridade de processos).
- **Mecanismo de Renderização e Agregação de Relatórios**:
  - Coletor de métricas agregadas por período a partir de eventos, métricas Prometheus e estado do `fwbull`.
  - Renderizador dual: HTML profissional, limpo e responsivo para clientes de e-mail + versão texto/ANSI colorida de alto contraste para o terminal.
- **Automação no Linux via Systemd Timers**:
  - Unidade de serviço de template `fwbull-report@.service`.
  - Timers nativos do systemd: `fwbull-report-daily.timer`, `fwbull-report-weekly.timer`, `fwbull-report-monthly.timer`, `fwbull-report-semiannual.timer`, `fwbull-report-annual.timer`.
- **Empacotamento e Manpages**:
  - Inclusão do binário `fwbull-report` nos pacotes Debian (`.deb`) e RPM (`.rpm`), manpages correspondentes (`fwbull-report.8`) e completions de shell.

## Capabilities

### New Capabilities
- `reports/engine`: Mecanismo central de agregação de métricas, consolidação de eventos por período, renderização de templates (terminal ANSI e HTML para e-mail) e despacho via SMTP ou sendmail.
- `reports/cli`: Ferramenta de linha de comando dedicada `fwbull-report` com interface amigável, cores, tabelas estruturadas, subcomandos de prévia, teste de envio, despacho e diagnóstico.

### Modified Capabilities
- `cli/commands`: Integração do subcomando `fwbull report` delegando para o utilitário `fwbull-report` e autocompletions de shell atualizados.
- `service/systemd`: Adição das unidades de serviço `fwbull-report@.service` e timers periódicos para automação no systemd.
- `packaging/deb-rpm`: Inclusão do novo executável `fwbull-report`, manpages e units de timer nos manifestos de empacotamento Debian e RPM.

## Impact

- **Código**:
  - Novo binário `src/bin/fwbull-report.rs`.
  - Novo módulo de biblioteca `src/reports/` (submódulos: `aggregator`, `renderer`, `mailer`, `config`, `cli`).
  - Extensão da estrutura de configuração em `src/config/mod.rs` (seção `ReportConfig`).
- **Dependências**:
  - Adição da crate `lettre` (para envio seguro de e-mails via SMTP com rustls/native-tls ou sendmail local) e opcionalmente uma engine leve de templates ou formatadores dedicados.
- **Sistemas**:
  - Nenhuma alteração no kernel ou regras do nftables em tempo de execução; a ferramenta opera em espaço de usuário, desacoplada do caminho crítico de filtragem de pacotes.
