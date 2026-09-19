## 1. Estruturas de Dados e Estado do TUI

- [x] 1.1 Definir enum `TuiViewMode` (`NetworkBans`, `ProcessAnomalies`) e estrutura `ProcessAnomalyRecord` em `src/cli/tui.rs`.
- [x] 1.2 Estender `TuiSnapshot` e `TuiApp` com campos para gerenciar o modo de visualização ativo e a lista de anomalias de processos.

## 2. Renderização de Telas e Widgets

- [x] 2.1 Atualizar `render_attack_hotspots` para exibir o status do `Process Monitor` no card "Engine Shields", indicando se está ativado com sua ação (`kill`, `log`, `alert`) ou desativado.
- [x] 2.2 Implementar `render_process_anomalies_table` para renderizar a tabela dedicada de processos anômalos interceptados (Timestamp, PID, Binário, Usuário, Caminho Volátil e Ação).
- [x] 2.3 Atualizar o fluxo principal `ui()` para alternar entre `render_bans_table` e `render_process_anomalies_table` de acordo com o `TuiViewMode`.
- [x] 2.4 Atualizar `render_footer` para incluir atalhos de alternância (`[Tab/p] Switch View`).

## 3. Interatividade e Tratamento de Eventos

- [x] 3.1 Adicionar manipuladores de teclas (`KeyCode::Tab`, `KeyCode::Char('p')`, `KeyCode::Char('b')`) no loop de `run_tui` para alternância de abas.
- [x] 3.2 Integrar a coleta de eventos/anomalias de processos no método `TuiApp::refresh()`.

## 4. Validação e Testes

- [x] 4.1 Validar compilação com `cargo check --bin fwbulltop` e executar testes unitários do workspace.
- [x] 4.2 Testar execução do `fwbulltop` assegurando renderização estável e saída sem corrupção de terminal.
