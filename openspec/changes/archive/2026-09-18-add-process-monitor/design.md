## Context

O `fwbull` é construído em Rust para ser um firewall de host de alto desempenho e baixo uso de recursos baseado em `nftables` e `tokio`. Para monitoramento de processos, é crucial evitar overhead de polling massivo de `/proc`, integrando-se nativamente com interfaces orientadas a eventos do Linux.

Consulte `proposal.md` para motivação e escopo geral.

## Goals / Non-Goals

**Goals:**
- Implementar listener de eventos de ciclo de vida de processo usando socket Netlink `cn_proc` (Process Connector) no Linux.
- Fornecer mecanismo assíncrono em Rust integrado ao runtime Tokio do daemon `fwbull`.
- Garantir consumo de CPU < 0.1% em repouso e < 4MB de RAM adicional.
- Implementar checagens rápidas de `/proc/<pid>/exe` e `/proc/<pid>/cmdline` apenas sob demanda (quando novos processos executam).
- Suportar respostas de `log`, `alert` (evento interno) e `kill` (`SIGKILL`).

**Non-Goals:**
- Implementar um motor de eBPF ou compilação de bytecode kernel neste momento (evitar dependência de toolchains externos e restrições de kernel).
- Substituir ferramentas complexas de EDR ou análise comportamental profunda de syscalls.
- Rastreamento completo de memória ou CPU profiling contínuo de todos os processos do SO.

## Decisions

### 1. Mecanismo de Escuta: Netlink Proc Connector (`cn_proc`)
- **Decisão**: Utilizar o `connector` Netlink do kernel (`NETLINK_CONNECTOR`, `CN_IDX_PROC`, `PROC_EVENT_EXEC`, `PROC_EVENT_EXIT`) via `libc` e socket Netlink assíncrono.
- **Alternativas consideradas**:
  - *Varredura periódica de `/proc` (Polling)*: Rejeitada devido ao alto custo de I/O, desperdício de CPU e atraso de até dezenas de segundos na detecção.
  - *eBPF / Tracepoints*: Rejeitada no momento devido à complexidade de build, dependência de verifier e requisitos estritos de versão do kernel. O Proc Connector é suportado universalmente no Linux desde kernels 2.6.

### 2. Estrutura do Módulo
- **Decisão**: Criar `src/process_monitor/` contendo:
  - `connector.rs`: Gerenciamento do socket Netlink e decodificação dos pacotes `nlmsghdr`, `cn_msg` e `proc_event`.
  - `inspector.rs`: Leitura pontual de `/proc/<pid>/exe`, verificação de `(deleted)` e validação de caminhos proibidos vs whitelists.
  - `actions.rs`: Execução de respostas configuradas (`log`, `alert`, `kill`).
  - `mod.rs`: Loop de serviço assíncrono gerenciado pelo ciclo de vida do `fwbull`.
- **Alternativas consideradas**: Colocar dentro de `src/lfd/`: Rejeitada para manter modularidade e permitir ativação/desativação independente via `fwbull.toml`.

### 3. Tratamento de Erros e Processos Efêmeros
- **Decisão**: Tratar `std::io::ErrorKind::NotFound` em `/proc/<pid>/exe` como término normal de processo de curtíssima duração (evitando logs ruidosos se o processo encerrou antes da leitura do symlink).

## Risks / Trade-offs

- **[Risco] Requer privilégio de `root` / `CAP_NET_ADMIN`**: O socket Netlink connector exige privilégios de administrador de rede.
  - *Mitigação*: O `fwbull` já executa como root/serviço do sistema gerenciado pelo `systemd` para controle do `nftables`.
- **[Risco] Falsos positivos com processos deletados durante atualizações de pacotes**: Durante `apt upgrade` ou atualizações de daemons, executáveis podem ser deletados enquanto rodam.
  - *Mitigação*: Permitir whitelist por usuários e caminhos (`ignore_users`, `ignore_paths`) e manter o modo `action = "log"` como padrão recomendado.

## Open Questions

- *Nenhum no momento.*
