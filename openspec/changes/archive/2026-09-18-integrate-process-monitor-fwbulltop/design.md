## Context

O `fwbulltop` é o painel TUI interativo baseado em `ratatui` e `crossterm` localizado em `src/cli/tui.rs`. Ele opera em loop assíncrono com taxa de atualização de 1s, renderizando métricas de sistema, throughput, agregados do `nftables`, tabela de bans ativos e o widget "Engine Shields".

Ver `proposal.md` para motivação e `specs/cli/commands/spec.md` para os requisitos de comportamento.

## Goals / Non-Goals

**Goals:**
- Exibir o status de ativação e ação configurada (`log`, `alert`, `kill`) do `process_monitor` no card "Engine Shields".
- Implementar controle de abas/modos de visualização (`TuiViewMode`) na tabela central (`NetworkBans` vs `ProcessAnomalies`).
- Suportar navegação intuitiva via teclado (`Tab` e tecla `p` para alternar visualização).
- Renderizar tabela dedicada para anomalias de processos (`Process Anomalies & Interceptions`) contendo colunas para Timestamp, PID, Processo/Binário, Usuário, Caminho Volátil e Ação Executada.
- Manter o loop de desenho do TUI sem travamentos de I/O e com consumo mínimo de memória.

**Non-Goals:**
- Alterar o subsistema de Netlink `cn_proc` no daemon `fwbull`.
- Criar dependências externas pesadas ou quebrar compatibilidade com terminais de dimensões padrão (80x24).

## Decisions

### Decisão 1: Modelo de Estado de Visualização (`TuiViewMode`)
- **Escolha**: Criar enum `enum TuiViewMode { NetworkBans, ProcessAnomalies }` dentro do `TuiApp`.
- **Alternativa Considerada**: Dividir a tela verticalmente para exibir ambas as tabelas simultaneamente.
- **Justificativa**: A divisão de tela comprometeria a legibilidade em terminais menores (80x24 ou 100x30). A alternância via `Tab` / `p` preserva a densidade de informação e flexibilidade.

### Decisão 2: Integração no "Engine Shields"
- **Escolha**: Adicionar uma linha específica:
  `Process Monitor    : ENABLED (kill) | ENABLED (log) | DISABLED` com formatação de cores (Verde/Amarelo/Vermelho) de acordo com `config.process_monitor.enabled` e `config.process_monitor.action`.
- **Alternativa Considerada**: Criar um card separado exclusivo para processos.
- **Justificativa**: O card "Engine Shields" já agrupa todos os subsistemas de proteção (LFD, Portscan, SYN Flood, Cluster). Manter tudo centralizado evita poluição visual.

### Decisão 3: Coleta de Eventos de Processos
- **Escolha**: Manter um buffer circular `VecDeque<ProcessAnomalyRecord>` no snapshot do TUI. Em modo standalone/leitura, se houver socket IPC (`/run/fwbull/events.sock`) ou log local, carregar eventos recentes; caso contrário, exibir estado seguro/esperando anomalias.
- **Alternativa Considerada**: Polling síncrono contínuo de `/proc`.
- **Justificativa**: Polling direto de `/proc` causaria overhead excessivo de CPU.

## Risks / Trade-offs

- **[Risco]** Falta de espaço vertical se novos elementos forem adicionados no card de Engine Shields.  
  *Mitigação*: Ajustar a altura do layout e manter o número de linhas compacto.
- **[Risco]** Usuário não perceber o atalho de alternância de abas.  
  *Mitigação*: Atualizar o título da tabela e a barra de rodapé (`render_footer`) para destacar claramente `[Tab/p] Switch View (Bans / Processes)`.
