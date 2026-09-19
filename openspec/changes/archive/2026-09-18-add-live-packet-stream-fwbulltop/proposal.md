## Why

Operadores de rede e administradores de segurança frequentemente necessitam inspecionar pacotes de rede em tempo real (*live packet streaming*) para validar regras de firewall, diagnosticar conexões legítimas bloqueadas e auditar ataques em tempo real diretamente pelo terminal, sem a necessidade de alternar para ferramentas externas complexas como `tcpdump` ou `tshark`.

## What Changes

- **Novo Modo de Visualização no `fwbulltop` (`Live Packet Stream`)**:
  - Adição do modo `TuiViewMode::LivePackets` acessível via atalhos de teclado (`Tab`, `s`).
- **Tabela de Inspeção de Pacotes em Tempo Real**:
  - Renderização contínua com colunas: `Hora`, `Interface`, `Direção (IN/OUT)`, `Origem (IP:Porta)`, `Destino (IP:Porta)`, `Protocolo (TCP/UDP/ICMP)` e `Ação (ACCEPT/DROP)`.
- **Buffer Circular com Limitação de Memória (Ring Buffer)**:
  - Armazenamento em fila deslizante (`VecDeque<PacketRecord>`) limitado a 50 eventos recentes, garantindo uso previsível de memória (< 1MB).
- **Filtros e Controles Interativos**:
  - Suporte a pausa/retomada de streaming (`Space` ou `p`) e alternância de modos de exibição no rodapé.

## Capabilities

### New Capabilities
<!-- Nenhuma nova capacidade raiz necessária -->

### Modified Capabilities
- `cli/commands`: Estender a especificação do `fwbulltop` para suportar streaming e inspeção de pacotes ao vivo em tempo real.

## Impact

- **Código Afetado**:
  - `src/cli/tui.rs`: Definição de `PacketRecord`, expansão de `TuiViewMode`, widget `render_live_packets_table`, captura/amostragem no loop do TUI.
- **Performance**:
  - Ring buffer com tamanho fixo para manter uso de memória sob estrito controle sem sobrecarga para o kernel.
