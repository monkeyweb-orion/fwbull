## Why

Servidores corporativos sofrem frequentemente com processos maliciosos ou órfãos (ex: mineradores de criptomoeda, backdoors persistentes, scripts rodando ininterruptamente a partir de `/tmp` ou `/dev/shm`) e necessitam de monitoramento contínuo em nível de SO. Além disso, quando clientes legítimos são temporariamente bloqueados por falhas sucessivas de login, eles frequentemente ficam desorientados com timeouts opacos de rede; o serviço de Messenger fornece uma página web informativa explicando a razão do bloqueio e o tempo restante do ban.

## What Changes

- **Process Watchdog (`[pt]` / Process Tracking)**:
  - Monitoramento contínuo de processos ativos em `/proc`.
  - Detecção de processos com tempo de execução excessivo (`max_runtime_secs`).
  - Detecção de processos consumindo memória além do limite estipulado (`max_rss_mb`).
  - Detecção imediata de processos executando binários ou scripts originados de diretórios temporários (`/tmp`, `/dev/shm`, `/var/tmp`).
  - Suporte a lista de exclusão de processos legítimos (`ignore_processes` / `pignore` por nome, path ou usuário).
  - Ação configurável de alerta e/ou terminação automática de processo (`kill_process = true` / SIGTERM/SIGKILL).
- **Messenger Service (`[messenger]`)**:
  - Servidor HTTP assíncrono minimalista embutido em Rust (via `tokio::net::TcpListener` ou hyper/axum leve) escutando em porta local (ex: porta 8888).
  - Geração de página HTML responsiva com informações do bloqueio (IP do cliente, motivo, timestamp, duração e contato de suporte).
  - Regras no compilador de firewall para redirecionar tráfego HTTP de IPs em `temp_deny` para a porta do serviço de Messenger.
- **Novos Eventos no EventBus**:
  - `ProcessAlert { pid, name, exe_path, username, runtime_secs, rss_mb, reason, killed, timestamp }`.

## Capabilities

### New Capabilities
- `audit/process-watchdog`: Monitoramento contínuo de processos no Linux, detecção de execução em diretórios voláteis, limites de CPU/memória e ações de terminação.
- `service/messenger`: Servidor HTTP minimalista de notificação para IPs temporariamente bloqueados.

### Modified Capabilities
- `firewall/ruleset`: Compilação de regras de redirecionamento (DNAT/redirect) para o serviço Messenger quando habilitado.

## Impact

- Novos módulos `src/audit/procwatch.rs` e `src/service/messenger.rs`.
- Extensão de `src/config/mod.rs` com seções `[process_watchdog]` e `[messenger]`.
- Adição de regras de redirecionamento em `src/firewall/ruleset.rs`.
- Adição de novos eventos em `src/events/mod.rs`.
- Novos cenários de teste unitário e testes no Docker Lab.
