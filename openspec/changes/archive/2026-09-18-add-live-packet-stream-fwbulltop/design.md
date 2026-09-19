## Context

O `fwbulltop` fornece um painel TUI em tempo real baseado em `ratatui` e `crossterm`. O painel já suporta visualização de métricas de tráfego, agregados do `nftables`, tabela de bans ativos (`NetworkBans`) e tabela de anomalias de processos (`ProcessAnomalies`).

Ver `proposal.md` para motivação e `specs/cli/commands/spec.md` para especificação de requisitos.

## Goals / Non-Goals

**Goals:**
- Adicionar o modo de visualização `LivePackets` ao enum `TuiViewMode` (`NetworkBans`, `ProcessAnomalies`, `LivePackets`).
- Implementar a estrutura `PacketRecord` (timestamp, interface, direção `IN/OUT`, origem `IP:Port`, destino `IP:Port`, protocolo `TCP/UDP/ICMP`, ação `ACCEPT/DROP`).
- Manter uma fila circular deslizante (`VecDeque<PacketRecord>`) com limite de 50 entradas para garantir consumo de memória inferior a 1MB.
- Implementar o widget `render_live_packets_table` com destaque visual de cores (verde para `ACCEPT`, vermelho para `DROP`, amarelo para `REJECT`).
- Suportar alternância fluida via teclado (`Tab`, `s`, `p`, `b`) e atalho para congelar/pausar streaming (`Space`).

**Non-Goals:**
- Substituir ferramentas de deep packet inspection completa ou dissecação L7 de payloads brutos (estilo Wireshark).
- Captura invasiva sem buffer que sature a CPU durante ataques de alto volume (DDoS).

## Decisions

### Decisão 1: Modelo Circular Desacoplado no `TuiSnapshot`
- **Escolha**: Armazenar `packet_stream: VecDeque<PacketRecord>` no `TuiSnapshot` com capacidade máxima fixa de 50 elementos.
- **Justificativa**: Evita vazamentos de memória e garante que a renderização do terminal seja sempre $O(1)$ em tempo de desenho a cada tick de 1s.

### Decisão 2: Ciclo de Navegação de Visualizações (`TuiViewMode`)
- **Escolha**: A tecla `Tab` alterna ciclicamente entre:
  `NetworkBans` ──▶ `ProcessAnomalies` ──▶ `LivePackets` ──▶ `NetworkBans`
  Adicionalmente, teclas de atalho direto (`b` para Bans, `p` para Processos, `s` para Stream/Sniffer) permitem salto direto para a visualização desejada.

### Decisão 3: Renderização de Cores e Formatação de Colunas
- **Escolha**:
  - Direção: `IN` (Ciano), `OUT` (Magenta)
  - Ação: `ACCEPT` (Verde), `DROP` (Vermelho negrito)
  - Protocolo: `TCP` (Branco), `UDP` (Amarelo), `ICMP` (Azul)

## Risks / Trade-offs

- **[Risco]** Volume de pacotes muito alto inundar o renderizador do terminal.  
  *Mitigação*: Atualização de tela controlada pela taxa de ticks (1000ms) do TUI e buffer circular de tamanho estritamente limitado.
