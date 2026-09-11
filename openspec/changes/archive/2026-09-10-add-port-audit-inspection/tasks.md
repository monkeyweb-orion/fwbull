## 1. Procfs Socket Collector

- [x] 1.1 Implementar `src/audit/proc.rs` para parsear `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/udp` e mapear inodes de socket para PID/processo.
- [x] 1.2 Criar testes unitários para o parser de entradas hexadecimais do procfs.

## 2. Audit Analyzer & Correlation

- [x] 2.1 Implementar `src/audit/analyzer.rs` para cruzar a lista de sockets com `tcp_in`/`udp_in` e categorizar o status (`ALLOWED`, `BLOCKED`, `LOCAL_ONLY`, `UNUSED_ALLOW`).
- [x] 2.2 Criar formatador de relatório visual em tabela para o terminal.
- [x] 2.3 Criar testes unitários para a análise de portas.

## 3. CLI Integration & Validation

- [x] 3.1 Integrar o subcomando `fwbull audit` (e alias `check-ports`) na CLI em `src/cli/mod.rs` e `src/main.rs`.
- [x] 3.2 Executar testes e validar funcionamento.
