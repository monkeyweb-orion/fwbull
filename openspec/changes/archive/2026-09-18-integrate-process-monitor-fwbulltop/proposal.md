## Why

O `fwbull` introduziu o subsistema de detecção de anomalias em tempo real (`[process_monitor]`), capaz de monitorar execuções de processos em caminhos proibidos (`/tmp`, `/dev/shm`, etc.), identificar binários deletados e mitigar ameaças via `log`, `alert` ou `kill` (Netlink `cn_proc`).

Contudo, o binário de observabilidade TUI (`fwbulltop`) atualmente reflete apenas métricas e escudos de rede/LFD (`LFD Watcher`, `Portscan`, `SYN Flood`, `Cluster`), deixando os operadores sem visibilidade imediata sobre o estado e as interceptações do monitor de processos no painel interativo.

## What Changes

- **Integração no painel "Engine Shields" do `fwbulltop`**:
  - Exibir o status do módulo `Process Monitor` como `ENABLED (<action>)` (ex: `ENABLED (kill)`, `ENABLED (log)`, `ENABLED (alert)`) ou `DISABLED`.
- **Suporte a alternância de visualização de segurança (Abas/Visão de Processos)**:
  - Adicionar controle por teclado (ex: tecla `Tab` ou `p`) no `fwbulltop` para alternar a visualização central entre o registro de bans de rede (`Active Ban & Threat Registry`) e os eventos/anomalias de processos interceptados (`Process Anomalies & Interceptions`).
- **Exibição de Contadores de Anomalias**:
  - Exibir métricas e contadores de anomalias/ações tomadas pelo monitor de processos quando ativo.
- **Atualização do rodapé com atalhos de navegação**:
  - Indicar atalhos de alternância (`[Tab/p] Switch View`, `[q] Quit`, `[r] Refresh`) na barra de rodapé.

## Capabilities

### New Capabilities
<!-- Nenhuma nova capacidade raiz necessária -->

### Modified Capabilities
- `cli/commands`: Estender a especificação do `fwbulltop` para incluir o status do `process_monitor`, contadores de anomalias e alternância de visualização de eventos de processos.

## Impact

- **Código Afetado**:
  - `src/cli/tui.rs`: Estrutura `TuiSnapshot`, renderização dos widgets `render_attack_hotspots` (Engine Shields), novo estado de visualização `ActiveTab` / `ViewMode`, tabela de anomalias de processos e rodapé.
  - `src/bin/fwbulltop.rs`: Sem alterações na assinatura de CLI, aproveita a inicialização existente.
- **Desempenho**:
  - Zero impacto no daemon `fwbull`.
  - No `fwbulltop`, o processamento de renderização permanece assíncrono e sem bloqueios no loop de eventos.
