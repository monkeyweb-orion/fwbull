## Why

O subsistema de Threat Intelligence do fwbull atualiza listas de IPs maliciosos periodicamente via download HTTP, mas ainda não possui persistência em cache local para inicialização a frio (cold boot) sem conexão ativa, possui uma lista limitada de feeds pré-configurados e carece de comandos dedicados na CLI (`fwbull threat status` e `fwbull threat sync`) para inspeção operacional e disparo manual de sincronização.

Evoluir esse mecanismo aumentará a resiliência em reinicializações de servidores, expandirá a cobertura de proteção contra brute-force e ataques distribuídos, e facilitará o diagnóstico e observabilidade do operador sem comprometer o footprint (<15MB RSS) e a performance de line-rate do firewall.

## What Changes

- **Cache Local e Cold Boot Instantâneo**: Persistência atômica das subnets sincronizadas em `/var/lib/fwbull/threat_intel.cache` para restauração imediata (<10ms) dos sets no kernel ao iniciar o daemon, mesmo sem conectividade com a internet.
- **Circuit Breaker e Validação de Sanidade**: Proteção contra feeds vazios, truncados ou corrompidos, impedindo o esvaziamento inadvertido dos sets do kernel.
- **Novos Feeds Pré-configurados**: Expansão do `fwbull.toml` com feeds curados de alta reputação e baixo falso positivo (IPsum Level 3+, CINS Army, GreenSnow).
- **Subcomandos CLI `fwbull threat`**:
  - `fwbull threat status`: Exibe estatísticas de sincronização, feeds ativos, contagem de subnets IPv4/IPv6 no kernel e estado do cache local.
  - `fwbull threat sync`: Força a sincronização imediata dos feeds via canal IPC (`/run/fwbull/events.sock`).

## Capabilities

### Modified Capabilities
- `threat-intel/feeds`: Adiciona suporte a cache local em disco, boot a frio instantâneo, novos feeds padrão e proteção com circuit breaker.
- `cli/commands`: Adiciona os subcomandos `threat status` e `threat sync` para gerenciamento de threat intelligence.

## Impact

- **Código Afetado**: `src/threat_intel/sync.rs`, `src/threat_intel/parser.rs`, `src/config/mod.rs`, `src/cli/mod.rs`, `src/cli/args.rs`, `src/events/ipc.rs`, `fwbull.toml`.
- **Arquivos em Disco**: Diretório de cache `/var/lib/fwbull/threat_intel.cache`.
- **Dependências**: Sem novas dependências externas pesadas (utiliza serde/tokio/reqwest já presentes).
- **Compatibilidade**: Totalmente retrocompatível com configurações existentes.
