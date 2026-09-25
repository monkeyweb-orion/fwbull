## Why

O binário final do `fwbull` atinge 7.3 MB e o daemon em execução aloca mais de 1.1 GB de memória virtual (VSZ) com 17 threads e loops de polling que disparam mais de mil subprocessos `nft` por hora, além de causar picos de alocações transitórias de memória durante o carregamento de grandes listas GeoIP e feeds de ameaças. Otimizar a compilação, o gerenciamento de threads do Tokio, o alocador de memória e o pipeline de geração de regras reduzirá o binário pela metade e o consumo de recursos para níveis mínimos, tornando o fwbull extremamente leve e rápido em servidores de qualquer porte.

## What Changes

- **Desacoplamento de TUI no binário principal**: Torna a feature `tui` (`ratatui` e `crossterm`) estritamente opt-in para o binário `fwbulltop`, removendo-a das dependências default do binário central `fwbull`.
- **Perfil de compilação otimizado para tamanho (`opt-level = "s"` / `"z"`)**: Ajusta as diretivas de compilação em release para priorizar tamanho de código e eficiência de cache L1 de instruções, reduzindo o tamanho do binário de 7.3 MB para aproximadamente 4 MB.
- **Dimensionamento explícito do Tokio Runtime**: Substitui o macro genérico `#[tokio::main]` no daemon por um runtime configurado com `worker_threads(2)` e `thread_stack_size(1MB)`, e utiliza runtime de thread única (`current_thread`) para comandos CLI rápidos, derrubando o uso de memória virtual (VSZ) de 1.1 GB para menos de 70 MB.
- **Integração de Alocador de Alta Performance (`mimalloc`)**: Adiciona suporte ao `mimalloc` em modo release para prevenir fragmentação de memória no heap a longo prazo e reduzir o Resident Set Size (RSS).
- **Geração de regras sem alocações transitórias (Zero-Allocation Streaming)**: Refatora o construtor de regras (`RulesetBuilder`) para escrever listas massivas de sub-redes (GeoIP e Threat Feeds) diretamente no buffer de saída sem criar vetores intermediários de `String` nem chamadas a `.join(", ")`.
- **Eliminação de Forks Redundantes de Métricas**: Substitui o polling periódico que executava 3 processos `nft` a cada 10 segundos por atualização orientada a eventos e contadores atômicos precisos.

## Capabilities

### New Capabilities
<!-- Nenhuma nova capacidade comportamental de usuário necessária -->

### Modified Capabilities
- `firewall/ruleset`: Otimização do streaming de conjuntos em lote (GeoIP e Threat Intel) garantindo geração contínua e sem picos de alocação de memória no heap.
- `metrics/prometheus`: Coleta de métricas e contadores de sets com precisão e sem dependência de subprocessos frequentes de polling que degradam recursos do sistema.

## Impact

- **Código afetado**: `Cargo.toml`, `src/main.rs`, `src/daemon/engine.rs`, `src/daemon/subsystems.rs`, `src/firewall/ruleset.rs`, `src/threat_intel/sync.rs`, `src/firewall/backend.rs`.
- **Dependências**: `mimalloc` adicionado (como alocador opcional/release); `ratatui` e `crossterm` desacoplados das dependências padrão do `fwbull`.
- **Binários**: `fwbull` significativamente menor (~4 MB); `fwbulltop` e `fwbull-api` permanecem com suas funcionalidades preservadas.
- **Sistemas operacionais**: Compatibilidade total preservada com Linux Debian/Ubuntu (deb) e RHEL/Fedora (rpm).
