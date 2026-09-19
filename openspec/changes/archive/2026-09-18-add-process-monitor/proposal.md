## Why

Servidores Linux frequentemente sofrem com processos maliciosos que executam a partir de diretórios temporários (`/tmp`, `/dev/shm`), binários que foram removidos do disco após execução (*deleted binaries*), ou scripts suspeitos rodando sob usuários desprivilegiados. 

Ferramentas como CSF implementam rastreamento de processos via varredura periódica de `/proc` (polling), o que gera overhead de CPU/IO e atraso na detecção. O `fwbull` precisa de um subsistema nativo de monitoramento de processos baseado em eventos (Netlink Proc Connector / `/proc`) de alta performance, tempo real e baixíssimo consumo de recursos.

## What Changes

- **Novo subsistema de monitoramento de processos (`process_monitor`)**:
  - Escuta em tempo real eventos de ciclo de vida de processos (`execve`, `exit`) via Netlink Proc Connector (`cn_proc`) no Linux com fallback/suporte a `/proc`.
  - Detecção de executáveis rodando a partir de diretórios proibidos/temporários configuráveis (`/tmp`, `/var/tmp`, `/dev/shm`, `/run/user`).
  - Detecção de binários deletados em execução (`/proc/<pid>/exe` apontando para arquivos marcados como `(deleted)`).
  - Verificação de contas de usuário e caminhos em whitelist (`ignore_paths`, `ignore_users`, `ignore_cmdlines`).
- **Ações configuráveis de resposta**:
  - `log`: Apenas registra alerta estruturado via `tracing`.
  - `alert`: Emite evento no barramento interno de eventos do `fwbull` para notificação / API.
  - `kill`: Envia sinal de terminação (`SIGTERM` / `SIGKILL`) ao processo identificado.
- **Configuração no `fwbull.toml`**:
  - Bloco `[process_monitor]` com flags de ativação, lista de diretórios proibidos, regras de ignorar e ação a ser tomada.
- **Integração com o barramento de eventos e métricas**:
  - Publicação de eventos `ProcessAnomalyDetected` para consumo pelo subsistema de eventos, logs e dashboard `fwbulltop`.

## Capabilities

### New Capabilities
- `process-monitor`: Subsistema de detecção e resposta a anomalias em processos em tempo real com baixo overhead.

### Modified Capabilities
<!-- Nenhuma especificação existente teve seus requisitos de comportamento alterados. -->

## Impact

- **Código**: Novo módulo `src/process_monitor/` (ou integrado a `src/lfd/process_monitor.rs`), expansão de `src/config/` e integração em `src/main.rs`.
- **APIs/Eventos**: Novo tipo de evento no barramento de eventos do `fwbull`.
- **Dependências**: Uso de chamadas de sistema Linux para Netlink (`libc` / sockets Netlink nativos) e manipulação de `/proc`.
- **Performance**: Consumo residual de CPU (< 0.1%) e memória (< 4MB) através de arquitetura orientada a eventos.
