## 1. Dependências e Estrutura de Configuração

- [x] 1.1 Adicionar dependência `lettre` com features de TLS e sendmail no `Cargo.toml`
- [x] 1.2 Implementar structs de configuração de relatórios (`ReportConfig`, `SmtpConfig`, `ScheduleConfig`, `RecipientConfig`) em `src/config/mod.rs`
- [x] 1.3 Adicionar valores padrão, deserialização via serde e resolução de credenciais por variáveis de ambiente (`env:VAR`)
- [x] 1.4 Escrever testes unitários validando parsing da seção `[reports]` no `fwbull.toml`

## 2. Motor de Agregação e Coleta de Dados

- [x] 2.1 Criar a estrutura do módulo `src/reports/` e expor em `src/lib.rs`
- [x] 2.2 Implementar agregador de estatísticas do firewall por período (`daily`, `weekly`, `monthly`, `semi-annual`, `annual`) em `src/reports/aggregator.rs`
- [x] 2.3 Coletar contadores de tráfego e regras ativas via backend nftables
- [x] 2.4 Consolidar incidentes de banimentos, eventos do LFD, varreduras de portscan e auditorias de processos no período selecionado

## 3. Renderização Multi-Formato

- [x] 3.1 Implementar renderizador HTML responsivo para e-mail com layout moderno, tabelas de incidentes e destaques de segurança
- [x] 3.2 Implementar renderizador ANSI para terminal com caixas Unicode UTF-8 (`┌─┐`), cores de alto contraste e suporte a `NO_COLOR`
- [x] 3.3 Implementar renderizador fallback em texto puro (`text/plain`) para envelopes MIME alternativos
- [x] 3.4 Escrever testes unitários garantindo formatação correta em diferentes larguras de terminal e integridade do HTML

## 4. Mecanismo de Envio e Persistência de Estado

- [x] 4.1 Implementar despachante SMTP seguro com suporte a STARTTLS / TLS e autenticação em `src/reports/mailer.rs`
- [x] 4.2 Implementar despachante para MTA local via binário sendmail (`/usr/sbin/sendmail`)
- [x] 4.3 Implementar persistência e verificação de estado em `/var/lib/fwbull/reports_state.json` para prevenção de envios duplicados
- [x] 4.4 Configurar controle de timeout rígido (15s) e tratamento resiliente de erros de transmissão

## 5. Ferramenta de Linha de Comando Dedicada (fwbull-report)

- [x] 5.1 Criar o binário `src/bin/fwbull-report.rs` e registrar target `[[bin]]` no `Cargo.toml`
- [x] 5.2 Implementar subcomando `preview` (ou `generate`) com suporte a `--period`, `--format` e `-o / --output`
- [x] 5.3 Implementar subcomando `test-email` com diagnóstico interativo assistido passo a passo (DNS, TCP, TLS, Auth, Entrega)
- [x] 5.4 Implementar subcomando `send` com opções `--to`, `--period` e `--dry-run`
- [x] 5.5 Implementar subcomando `dispatch` para execução acionada por agendadores periódicos
- [x] 5.6 Implementar subcomando `status` para exibir histórico de despachos e periodicidades ativas

## 6. Integração com CLI Principal e Automação Linux

- [x] 6.1 Adicionar subcomando `report` no CLI principal `fwbull` delegando para as rotinas do motor de relatórios
- [x] 6.2 Criar unidade de serviço systemd `systemd/fwbull-report@.service`
- [x] 6.3 Criar unidades de timer systemd (`fwbull-report-daily.timer`, `fwbull-report-weekly.timer`, `fwbull-report-monthly.timer`, `fwbull-report-semiannual.timer`, `fwbull-report-annual.timer`)
- [x] 6.4 Atualizar `Cargo.toml` (`[package.metadata.deb]` e `[package.metadata.generate-rpm]`) incluindo o binário `/usr/sbin/fwbull-report`, manpage `fwbull-report.8` e timers
- [x] 6.5 Atualizar scripts de instalação e desinstalação (`scripts/install.sh`, `scripts/uninstall.sh`)

## 7. Testes, Validação e Autocompletion

- [x] 7.1 Escrever testes unitários e de integração para os subcomandos do `fwbull-report` (incluindo flags `--dry-run` e `--format`)
- [x] 7.2 Gerar autocompletions de shell para `fwbull-report` (bash, zsh, fish)
- [x] 7.3 Criar página de manual `man/fwbull-report.8` documentando todos os subcomandos e exemplos práticos
