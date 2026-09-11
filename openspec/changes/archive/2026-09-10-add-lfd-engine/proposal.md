## Why

A proteção de um servidor exige reação automática a ataques em tempo real. O CSF clássico tem no LFD (Login Failure Daemon) sua funcionalidade mais importante: vigiar logs de autenticação (SSH, Web, Mail, FTP) e banir temporária ou permanentemente IPs que excederem o limite de tentativas inválidas de login.

Esta mudança introduz o **LFD Engine** no **`fwbull`**, implementado em **Rust assíncrono**, com consumo residual de memória (< 10MB RSS), tail de logs com suporte a rotação (`logrotate`) e detecção de força bruta via `RegexSet` de alta velocidade.

## What Changes

- **Log Tailer Assíncrono (`src/lfd/watcher.rs`)**:
  - Acompanhamento não bloqueante de arquivos de log em tempo real usando Tokio IO / Inotify.
  - Detecção automática de rotação e truncamento de arquivos de log.
- **Motor de Padrões & Regras de Falha (`src/lfd/rule.rs`)**:
  - Regras regex pré-compiladas para autenticação SSH (`Failed password`, `Invalid user`, `Connection closed by authenticating user`), com suporte a extensibilidade para outros serviços.
- **Rastreador de Falhas com Janela Deslizante (`src/lfd/tracker.rs`)**:
  - Contador temporal de falhas por IP com expiração em memória (LRU cache / janela deslizante).
  - Gatilho automático de bloqueio no `nftables` via `temp_deny_ipv4` / `temp_deny_ipv6` ao atingir o limite configurado (ex: 5 falhas em 300 segundos = ban por 3600 segundos).
- **Integração na Configuração TOML (`fwbull.toml`)**:
  - Seção `[lfd]` configurável: ativação, caminho do log (`/var/log/auth.log`), limite de tentativas (`max_failures`), janela de tempo (`failure_window_secs`), tempo de banimento (`temp_ban_secs`).
- **Comando Daemon (`fwbull daemon`)**:
  - Execução contínua do firewall + monitor LFD em segundo plano.

## Capabilities

### New Capabilities
- `lfd/watcher`: Monitoramento e streaming assíncrono de linhas de arquivos de log com suporte a rotação.
- `lfd/detector`: Extração de IPs e classificação de eventos de falha de autenticação via regex de alto desempenho.
- `lfd/tracker`: Rastreamento de falhas por janela deslizante de tempo e orquestração de banimentos temporários.

### Modified Capabilities
<!-- Nenhuma modificada -->

## Impact

- **Dependências**: Adição da crate `regex` no `Cargo.toml`.
- **Performance**: O monitoramento é orientado a eventos (I/O assíncrono), garantindo CPU e memória quase nulas em repouso.
