## Context

O `fwbull` opera como um firewall de host de alta performance em Linux, combinando filtragem no kernel via `nftables`, detecção de invasão via LFD e monitoramento de integridade de processos. O ecossistema já utiliza arquitetura de múltiplos binários:
- `fwbull`: motor principal e CLI de controle de regras;
- `fwbulltop`: dashboard TUI interativo no terminal;
- `fwbull-api`: serviço daemon REST API independente.

Veja `proposal.md` para a motivação detalhada desta mudança. Esta arquitetura introduz o quarto binário especializado: **`fwbull-report`**, dedicado exclusivamente à compilação, pré-visualização no terminal e despacho de relatórios periódicos do firewall.

## Goals / Non-Goals

**Goals:**
- **Binário independente (`fwbull-report`)**: Isolamento completo em relação ao daemon de filtragem de pacotes, garantindo que conexões SMTP lentas ou falhas de rede externa jamais afetem o firewall.
- **Experiência de terminal de primeiro nível (CLI amigável)**:
  - Visualização formatada em cores ANSI e caixas UTF-8 com `preview` / `generate`.
  - Diagnóstico assistido passo a passo de entrega de e-mail com `test-email`.
  - Disparo manual sob demanda com suporte a `--dry-run`.
  - Consulta de histórico e agendamentos com `status`.
- **Renderização dual (HTML + Terminal)**:
  - HTML estilizado e responsivo para leitura em clientes de correio (desktop e mobile).
  - Tabela formatada e resumida em texto puro e ANSI para terminais e logs.
- **Flexibilidade de envio**: Suporte a servidores SMTP remotos (com TLS/STARTTLS e autenticação) e binário sendmail local (`/usr/sbin/sendmail`).
- **Automação via Systemd Timers**: Agendamento nativo do Linux via `fwbull-report@.service` e timers associados (`daily`, `weekly`, `monthly`, `semiannual`, `annual`).
- **Persistência de estado**: Registro de data/hora do último envio em `/var/lib/fwbull/reports_state.json` para evitar envios duplicados.

**Non-Goals:**
- Implementar um agendador residente em memória dentro do daemon `fwbull` (o agendamento deve ser delegado aos timers do systemd ou cron do SO).
- Implementar servidor SMTP embutido (o `fwbull` atua estritamente como cliente de envio).
- Criar dashboard web para relatórios nesta etapa (a interface web pertence ao escopo do `fwbull-api`).

## Decisions

### 1. Binário dedicado `fwbull-report` vs thread em segundo plano no `fwbull`
- **Decisão**: Criar o executável dedicado `src/bin/fwbull-report.rs` (`/usr/sbin/fwbull-report`), complementado por um wrapper de conveniência no CLI principal (`fwbull report ...`).
- **Racional**: Envio de e-mail requer resolução DNS externa, handshakes TLS, timeouts de rede e renderização de strings HTML. Manter isso separado do daemon core do firewall preserva a estabilidade, minimiza o footprint de memória do daemon de filtragem de pacotes e adere ao padrão já consolidado no projeto com `fwbulltop` e `fwbull-api`.
- **Alternativas consideradas**: Thread interna no daemon `fwbull`. Rejeitada devido ao risco de bloquear workers ou consumir recursos desnecessários continuamente.

### 2. Mecanismo de entrega via crate `lettre`
- **Decisão**: Utilizar a crate `lettre` com transporte SMTP seguro (`rustls-tls` ou `native-tls`) e transporte `SendmailTransport` para entrega local.
- **Racional**: `lettre` é a biblioteca padrão e madura no ecossistema Rust para composição MIME multipart (HTML + Plain text) e conexões SMTP robustas, evitando a necessidade de scripts externos em Python ou dependência do utilitário `mailx`.
- **Alternativas consideradas**: Invocação manual de `curl` via subprocesso ou script bash. Rejeitada por falta de portabilidade, fragilidade na validação de erros e injeção de parâmetros.

### 3. Modelo de Configuração declarativo no `fwbull.toml`
- **Decisão**: Introduzir a seção `[reports]` com configurações globais de transporte (`[reports.smtp]`) e blocos específicos por periodicidade (`[reports.daily]`, `[reports.weekly]`, etc.) contendo lista de destinatários `{ name = "...", email = "..." }`.
- **Racional**: Permite que diferentes públicos recebam periodicidades diferentes (ex: equipe de NOC recebe relatórios diários de incidentes operacionais; gestão/diretoria recebe relatórios mensais e anuais consolidados).
- **Exemplo de estrutura**:
  ```toml
  [reports]
  enabled = true
  delivery = "smtp" # ou "sendmail"

  [reports.smtp]
  host = "smtp.empresa.com"
  port = 587
  encryption = "starttls" # "starttls", "tls", "none"
  username = "fwbull@empresa.com"
  password = "env:FWBULL_SMTP_PASSWORD" # ou string direta
  from = "fwbull Firewall <fwbull@empresa.com>"

  [reports.daily]
  enabled = true
  recipients = [
    { name = "NOC Team", email = "noc@empresa.com" }
  ]

  [reports.weekly]
  enabled = true
  recipients = [
    { name = "Security Team", email = "sec@empresa.com" }
  ]
  ```

### 4. Experiência de Uso no Terminal (CLI Amigável)
- **Decisão**: Desenhar a saída de terminal com caixas Unicode (`┌─┐`), indicadores de status claros (`✔`, `✖`, `ℹ`), cores ANSI de alto contraste e suporte automático a detecção de `NO_COLOR` e redirecionamento de pipe para stdout.
- **Subcomandos estruturados**:
  - `fwbull-report preview [--period <period>] [--format <terminal|html|json>]`: saída visual direta;
  - `fwbull-report test-email --to <email>`: verificação interativa com diagnóstico por etapa;
  - `fwbull-report send [--period <period>] [--to <email>] [--dry-run]`: execução pontual;
  - `fwbull-report dispatch --period <period>`: chamada do agendador;
  - `fwbull-report status`: visualização tabular do estado.

### 5. Coleta e Agregação de Dados
- **Decisão**: O `fwbull-report` coleta dados a partir de:
  1. Conexão IPC local com o daemon via `/run/fwbull/events.sock` (se o daemon estiver ativo);
  2. Leitura direta do registro de bans e histórico em `/var/lib/fwbull/` e arquivos de log;
  3. Contadores de regras ativas diretamente via leitura do `nftables`.
- **Racional**: Garante que o relatório possa ser gerado mesmo em momentos em que o daemon esteja sendo reiniciado ou sob manutenção.

## Risks / Trade-offs

- **[Risco: Servidor SMTP remoto indisponível ou instável]**
  → *Mitigação*: Timeout rígido de conexão (15s por padrão), isolamento de processo no binário `fwbull-report` (não afeta o firewall), logging estruturado do motivo do erro e retenção da tentativa no histórico de execução.
- **[Risco: Credenciais SMTP expostas no arquivo de configuração]**
  → *Mitigação*: Suporte a referências de variáveis de ambiente no `fwbull.toml` (ex: `password = "env:SMTP_PASSWORD"`), além de permissões restritas (0600/0640) para o arquivo de configuração.
- **[Risco: Disparos múltiplos acidentais em caso de reinicialização do servidor]**
  → *Mitigação*: Persistência de timestamp de envio em `/var/lib/fwbull/reports_state.json`. O `dispatch` valida se a janela do período atual já foi cumprida antes de reenviar.

## Migration Plan

1. **Compatibilidade Retroativa**: A funcionalidade é 100% aditiva. Se a seção `[reports]` não estiver configurada ou possuir `enabled = false`, o comportamento do firewall e dos utilitários existentes permanece inalterado.
2. **Instalação e Empacotamento**: A atualização dos pacotes `.deb` e `.rpm` instalará o executável `/usr/sbin/fwbull-report`, a manpage `fwbull-report.8` e disponibilizará os templates de serviço em `/lib/systemd/system/`.
3. **Rollback**: Caso seja necessário desabilitar relatórios, basta parar os timers do systemd (`systemctl disable --now fwbull-report-*.timer`) ou ajustar `enabled = false` no `fwbull.toml`.
