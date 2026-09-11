## 1. Dependencies & Configuration Update

- [x] 1.1 Adicionar a crate `regex` ao `Cargo.toml`.
- [x] 1.2 Estender a configuração `fwbull.toml` com a seção `[lfd]` (`enabled`, `log_path`, `max_failures`, `failure_window_secs`, `temp_ban_secs`).
- [x] 1.3 Criar testes unitários para a configuração do LFD.

## 2. LFD Rules & Detection Engine

- [x] 2.1 Implementar o módulo de detecção (`src/lfd/detector.rs`) com padrões regex para OpenSSH.
- [x] 2.2 Criar testes unitários para extração de IPs de diferentes formatos de logs do OpenSSH.

## 3. Sliding Window Failure Tracker

- [x] 3.1 Implementar o rastreador de falhas (`src/lfd/tracker.rs`) com expiração de janelas deslizantes.
- [x] 3.2 Integrar o gatilho de bloqueio com o `IpSetManager` para registrar `temp_deny_ipv4` e `temp_deny_ipv6`.
- [x] 3.3 Criar testes unitários para o acumulador e expiração de falhas.

## 4. Async Log Watcher & Daemon Integration

- [x] 4.1 Implementar o tail assíncrono de arquivos (`src/lfd/watcher.rs`) com suporte a rotação de log.
- [x] 4.2 Conectar watcher, detector, tracker e backend no comando `fwbull daemon`.
- [x] 4.3 Validar a compilação, execução e testes de integração do LFD.
