## 1. Configuração de Compilação e Otimização do Binário

- [x] 1.1 Desacoplar a feature `tui` do `default` em `Cargo.toml`, mantendo-a como requisito estrito do binário `fwbulltop`
- [x] 1.2 Adicionar dependência do alocador de alta performance `mimalloc` em `Cargo.toml`
- [x] 1.3 Configurar `[profile.release]` com `opt-level = "s"` para redução do tamanho do código e otimização de cache L1 de instruções

## 2. Alocador Global e Gerenciamento de Runtime Tokio

- [x] 2.1 Configurar `mimalloc` como `#[global_allocator]` em modo release no executável
- [x] 2.2 Refatorar inicialização em `src/main.rs`: substituir `#[tokio::main]` por runtime manual `current_thread` para comandos CLI rápidos
- [x] 2.3 Configurar runtime do daemon com `worker_threads(2)` e `thread_stack_size(1MB)` para reduzir drasticamente a memória virtual (VSZ)

## 3. Streaming Zero-Allocation em Conjuntos Massivos (GeoIP & Threat Intel)

- [x] 3.1 Refatorar `RulesetBuilder` em `src/firewall/ruleset.rs` para escrever conjuntos GeoIP diretamente no buffer sem gerar vetores intermediários de `String` ou chamadas a `.join()`
- [x] 3.2 Refatorar `FeedSyncWorker::apply_to_nftables` em `src/threat_intel/sync.rs` para serializar blocos de ameaças diretamente no buffer do script nftables

## 4. Métricas Orientadas a Eventos e Remoção de Forks Periódicos

- [x] 4.1 Atualizar `IpSetManager` e barramento de eventos para manter contadores atômicos precisos de bans ativos e sets
- [x] 4.2 Refatorar `spawn_metrics_poller` em `src/daemon/subsystems.rs` eliminando o loop de polling com `fork`/`exec` a cada 10 segundos

## 5. Validação, Testes e Medição de Recursos

- [x] 5.1 Executar a suíte de testes unitários e de integração (`cargo test`) garantindo integridade das regras
- [x] 5.2 Compilar versão de release e validar medições de tamanho do binário (`size`, `ls -lh`) comparando com os 7.3 MB iniciais
- [x] 5.3 Validar contagem de threads e memória virtual/residente do daemon em execução
- [x] 5.4 Verificar integridade dos manifests de empacotamento Debian e RPM
