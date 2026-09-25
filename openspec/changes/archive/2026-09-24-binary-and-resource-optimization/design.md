## Context

Consulte [proposal.md](proposal.md) para a motivação central.
Atualmente, o `fwbull` é compilado com `opt-level = 3` e agrega dependências de interface gráfica terminal (`ratatui`, `crossterm`) por padrão no binário principal, mesmo com a existência de um binário dedicado `fwbulltop`.
Além disso, a inicialização do daemon através da macro padrão `#[tokio::main]` cria uma threadpool com número de threads igual ao total de núcleos de CPU da máquina, cada qual alocando pilhas virtuais padrão de 8 MB e arenas glibc de 64 MB, totalizando 1.1 GB de espaço de endereçamento virtual (VSZ) para um serviço que monitora eventos do sistema.
Adicionalmente, loops periódicos de polling disparam subprocessos `nft` de forma recorrente e a compilação de grandes regras GeoIP aloca centenas de milhares de strings intermediárias no heap.

## Goals / Non-Goals

**Goals:**
- Reduzir o tamanho do binário compilado em modo release de 7.3 MB para aproximadamente 4 MB.
- Reduzir o consumo de memória virtual (VSZ) do daemon de ~1.1 GB para menos de 70 MB e o RSS para menos de 7 MB.
- Limitar o daemon a no máximo 2-3 worker threads e tamanho de stack configurado para 1 MB.
- Fazer os comandos de CLI rápidos (`status`, `deny`, `allow`, etc.) utilizarem runtime de thread única (`current_thread`) sem custo de instanciação de pool multithread.
- Eliminar o subprocesso periódico de polling de métricas que executava `nft` a cada 10 segundos, migrando para contadores atômicos orientados a eventos.
- Implementar zero-allocation streaming na serialização de conjuntos de GeoIP e feeds de Threat Intel em transações `nftables`.

**Non-Goals:**
- Não reescrever os parsers de configuração ou remover funcionalidades existentes do fwbull.
- Não alterar as interfaces de linha de comando ou quebrar a compatibilidade de scripts e flags CLI existentes.
- Não descontinuar o `fwbulltop` (que continua disponível como binário dedicado com suporte a TUI).

## Decisions

### 1. Desacoplamento da feature `tui` do `default`
- **Decisão:** Remover `tui` do vetor `default` de features em `Cargo.toml`. O binário `fwbulltop` mantém `required-features = ["tui"]`, enquanto o binário `fwbull` não compilará `ratatui` e `crossterm`.
- **Alternativas consideradas:** Manter tudo em um único binário e invocar via `fwbull top`. *Desvantagem:* infla em mais de 3 MB o binário de produção do firewall e seus pacotes .deb/.rpm sem necessidade para servidores headless.

### 2. Ajuste do perfil de release (`opt-level = "s"`)
- **Decisão:** Alterar `opt-level = 3` para `opt-level = "s"` no `[profile.release]`.
- **Racional:** O fwbull é um orquestrador e guardião de espaço de usuário; a filtragem real de pacotes é executada no kernel Linux via nftables. `opt-level = "s"` preserva as otimizações de performance mas desativa expansões de loop (loop unrolling) e inlines excessivos, reduzindo o tamanho das seções de texto (`.text`) e aumentando a localidade em cache L1i.
- **Alternativas consideradas:** `opt-level = "z"`. *Desvantagem:* pode desativar vetorizações benéficas em rotinas criptográficas do cluster sem ganho apreciável de tamanho adicional em relação a `"s"`.

### 3. Gerenciamento explícito de runtime Tokio por caso de uso
- **Decisão:** Substituir `#[tokio::main]` em `src/main.rs` por inicialização manual:
  - Se o comando for `Commands::Daemon`, inicializa um runtime multithread com `worker_threads(2)` e `thread_stack_size(1024 * 1024)`.
  - Para comandos efêmeros (`Start`, `Stop`, `Status`, `Ruleset`, `Audit`, flags `-a`, `-d`, `-r`, etc.), executa diretamente com `tokio::runtime::Builder::new_current_thread().enable_all()`.
- **Racional:** Evita criar dezenas de threads de SO e arenas de heap da glibc para comandos que duram milissegundos, e estabiliza o daemon em 2 threads assíncronas.

### 4. Integração do alocador `mimalloc`
- **Decisão:** Habilitar `mimalloc` como alocador global em modo release sob target Linux:
  ```rust
  #[cfg(not(debug_assertions))]
  #[global_allocator]
  static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;
  ```
- **Racional:** `mimalloc` possui desempenho de alocação multithread superior ao `glibc malloc`, não fragmenta a memória ao longo de dias de execução contínua e devolve páginas ao kernel prontamente.
- **Alternativas consideradas:** `jemalloc`. *Desvantagem:* `jemalloc` possui footprint de metadados ligeiramente maior que `mimalloc` para pequenas aplicações.

### 5. Zero-Allocation Streaming de Regras e Transações
- **Decisão:** No `RulesetBuilder` ([src/firewall/ruleset.rs](file:///home/fernando/Projects/fwbull/src/firewall/ruleset.rs)) e `FeedSyncWorker` ([src/threat_intel/sync.rs](file:///home/fernando/Projects/fwbull/src/threat_intel/sync.rs)), iterar sobre `IpNet` escrevendo diretamente no buffer `String` de saída via `write!(out, ...)` com delimitadores condicionais, em vez de coletar em `Vec<String>` e chamar `.join(", ")`.
- **Racional:** Em bases com 50.000 a 100.000 IPs, evita a criação de 100.000 objetos `String` e arrays no heap, reduzindo o consumo de memória transiente a praticamente zero.

### 6. Contabilidade de Métricas Orientada a Eventos
- **Decisão:** Remover o spawn de `nft list set` a cada 10 segundos em `spawn_metrics_poller`. Manter os contadores `temp_deny_ips_count`, `deny_ips_count` e `allow_ips_count` sincronizados através de operações atômicas nos métodos de mutação do `IpSetManager` e na inicialização/recarga do daemon.
- **Racional:** Elimina 18 invocações de subprocessos (`fork`/`exec`) por minuto, corrigindo também a falha onde `list_set` retornava tamanho estático `1`.

## Risks / Trade-offs

- **[Risco]** `mimalloc` requer compilador C para compilação nativa.
  - *Mitigação:* `mimalloc` é suportado nativamente na toolchain padrão Linux e já compila em qualquer ambiente onde o fwbull é construído (gcc/clang).
- **[Risco]** Limitar a 2 worker threads no daemon pode enfileirar tarefas se houver bloqueios síncronos de I/O.
  - *Mitigação:* Todas as operações bloqueantes do fwbull utilizam `tokio::task::spawn_blocking` ou APIs assíncronas do Tokio. 2 threads suportam milhares de conexões assíncronas concorrentes com folga.

## Migration Plan

1. O empacotamento (`packaging/debian` e rpm) continuará gerando os mesmos três binários (`fwbull`, `fwbulltop`, `fwbull-api`).
2. Nenhuma alteração é necessária nos arquivos de configuração do usuário (`/etc/fwbull/fwbull.toml`).
3. Ao atualizar o pacote, os serviços systemd continuarão operando de forma transparente com menor consumo de memória imediato.
