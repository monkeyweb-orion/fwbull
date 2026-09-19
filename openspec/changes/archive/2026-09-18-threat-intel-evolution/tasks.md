## 1. Cache Local e Resiliência

- [x] 1.1 Implementar funções de serialização e desserialização rápida de subnets em `/var/lib/fwbull/threat_intel.cache` em `src/threat_intel/sync.rs`.
- [x] 1.2 Integrar carregamento a frio (cold boot) no startup do firewall para aplicar o cache local no nftables em < 10ms.
- [x] 1.3 Implementar lógica de Circuit Breaker para validar sanidade do conteúdo baixado e impedir esvaziamento das regras do kernel.

## 2. Novos Feeds e Configuração

- [x] 2.1 Adicionar novos feeds curados (IPsum Level 3+, CINS Army, GreenSnow) no `fwbull.toml` e no struct `ThreatIntelConfig` em `src/config/mod.rs`.
- [x] 2.2 Atualizar documentação de configuração e man pages (`man/fwbull.toml.5`, `docs/03-configuration.md`).

## 3. Comandos CLI `fwbull threat`

- [x] 3.1 Adicionar subcomandos `threat status` e `threat sync` no parser da CLI (`src/cli/args.rs` e `src/cli/mod.rs`).
- [x] 3.2 Implementar handler de `fwbull threat status` formatando resumo operacional, contagem de subnets e status do cache.
- [x] 3.3 Implementar handler de `fwbull threat sync` com disparo de sincronização via IPC socket e fallback standalone.

## 4. Testes e Validação

- [x] 4.1 Criar testes unitários para o leitor/escritor de cache e para o circuit breaker em `src/threat_intel/`.
- [x] 4.2 Validar a inicialização a frio, execução dos comandos CLI e transações do nftables via bateria de testes (`cargo test`).
