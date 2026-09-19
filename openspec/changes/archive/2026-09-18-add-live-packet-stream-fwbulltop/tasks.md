## 1. Estruturas de Dados e Estado do TUI

- [x] 1.1 Expandir `TuiViewMode` com a variante `LivePackets` e definir a estrutura `PacketRecord` em `src/cli/tui.rs`.
- [x] 1.2 Adicionar o buffer circular `packet_stream: VecDeque<PacketRecord>` e flag de pausa ao `TuiSnapshot` e `TuiApp`.

## 2. Renderização de Telas e Widgets

- [x] 2.1 Implementar a função `render_live_packets_table` com cabeçalhos de coluna (Hora, Interface, Direção, Origem, Destino, Protocolo, Ação) e estilos de cores contextuais.
- [x] 2.2 Atualizar o seletor `ui()` para renderizar `render_live_packets_table` quando o modo `LivePackets` estiver ativo.
- [x] 2.3 Atualizar títulos dos blocos de tabela e a barra de rodapé (`render_footer`) para refletir a nova aba e atalhos (`[Tab/s] Live Stream`, `[Space] Pause`).

## 3. Interatividade e Ciclo de Eventos

- [x] 3.1 Atualizar o tratamento de teclas em `run_tui` para suporte a `s` (atalho Sniffer/Stream), `Space` (pausar/despausar) e ciclo completo via `Tab`.
- [x] 3.2 Integrar a coleta/alimentação contínua de pacotes no buffer circular durante o `TuiApp::refresh()`.

## 4. Validação e Testes

- [x] 4.1 Validar compilação com `cargo check --bin fwbulltop` e executar a suíte de testes unitários e de integração.
- [x] 4.2 Testar execução do `fwbulltop` garantindo ciclagem fluida entre as três abas (`Bans`, `Processes`, `LivePackets`) e encerramento limpo do terminal.
