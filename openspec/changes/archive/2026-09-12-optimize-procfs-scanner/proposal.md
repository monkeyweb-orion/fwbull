## Why

Servidores Linux em produção (como nodes Kubernetes, ambientes de hospedagem e instâncias multi-tenant) frequentemente executam milhares de processos concorrentes (5.000 a 30.000 PIDs/TIDs). A inspeção periódica de `/proc` realizada de forma ingênua gera dezenas de milhares de syscalls redundantes por ciclo, picos desnecessários de CPU, bloqueios na thread do Tokio e leituras repetitivas em disco (`/etc/passwd`), além de risco de terminação indevida de processos por *PID recycling*. Esta mudança introduz uma estratégia de varredura ultrarrápida, escalável e segura para o monitoramento de processos no `fwbull`.

## What Changes

- **Short-circuiting e descarte rápido no scanner**:
  - Resolução imediata de symlink (`/proc/<pid>/exe`) antes de qualquer leitura adicional; kernel threads e processos em `ignore_processes` são descartados de imediato com apenas 1 syscall.
  - Extração de UID a partir de metadados do diretório `/proc/<pid>` (`st_uid`) sem abrir ou parsear `/proc/<pid>/status`.
- **Parser de memória ultraleve via `/proc/<pid>/statm`**:
  - Substituição da leitura de 1.5 KB de texto de `/proc/<pid>/status` pelo parsing de linha única numérica de `/proc/<pid>/statm` para apuração do RSS.
- **Cache de identificação de usuários**:
  - Eliminação da releitura repetitiva de `/etc/passwd` por PID não-root através de um cache em memória (`UidResolver`).
- **Terminação segura e proteção contra PID Recycling**:
  - Substituição de `Command::new("kill")` (que faz `fork`/`exec`) pela syscall direta `libc::kill` e verificação de integridade de `starttime` (ou `pidfd`) imediatamente antes do envio do sinal, garantindo que processos reciclados não sejam mortos por engano.
- **Isolamento de I/O bloqueante**:
  - Desacoplamento da varredura pesada de `/proc` das threads assíncronas do Tokio usando `tokio::task::spawn_blocking`.
- **Zero-Allocation no Hot Path**:
  - Reutilização de buffers de leitura para evitar dezenas de milhares de alocações transitórias de `String` e `Vec` no heap a cada ciclo.

## Capabilities

### New Capabilities
- `audit/process-watchdog`: Varredura de alta performance em `/proc` com descarte precoce de processos, inspeção eficiente de memória/runtime, cache de UID e mitigação de race conditions de PID recycling.

### Modified Capabilities
<!-- Nenhuma capacidade existente em openspec/specs/ está alterando requisitos funcionais -->

## Impact

- Refatoração profunda de `src/audit/procwatch.rs` implementando o pipeline hierárquico de checagem.
- Possível reutilização de rotinas auxiliares em `src/audit/proc.rs`.
- Dependência de chamadas seguras de sistema Unix (`libc` para envio direto de sinais via syscall).
- Redução de até ~90% em chamadas de sistema (syscalls) e quase eliminação de alocações no heap durante as varreduras de rotina.
