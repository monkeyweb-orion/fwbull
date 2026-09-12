## Context

O daemon `fwbull` inclui o serviço `ProcessWatchdog` (`src/audit/procwatch.rs`) para monitorar processos maliciosos e abusos de recursos no Linux. Conforme identificado em `proposal.md`, a implementação inicial lê múltiplos arquivos de texto por PID (`status`, `cmdline`, `stat`, `exe`) e relê repetidamente `/etc/passwd` para cada processo não-root. Em sistemas com milhares de PIDs, essa abordagem gera dezenas de milhares de syscalls, picos de CPU no subsistema VFS do kernel e bloqueio do worker thread do Tokio.

Este documento de design detalha a arquitetura de alta performance, descarte rápido (*short-circuiting*), reutilização de buffers e mitigação de *PID recycling*.

## Goals / Non-Goals

**Goals:**
- Reduzir o tempo de varredura periódica para menos de 15ms em servidores com mais de 5.000 processos ativos.
- Eliminar 100% das releituras de `/etc/passwd` por PID através de cache em memória.
- Reduzir o número de chamadas de sistema (syscalls) em até 90% através de pipeline hierárquico e *early exit*.
- Eliminar o overhead de `fork`/`exec` na terminação de processos, utilizando syscalls nativas (`libc::kill`) com proteção ativa contra *PID recycling*.
- Garantir que a varredura de `/proc` nunca bloqueie as threads do runtime assíncrono do Tokio (`spawn_blocking`).

**Non-Goals:**
- Implementar monitoramento via eBPF ou Netlink `CN_PROC` nesta fase (o objetivo é manter a compatibilidade universal com qualquer kernel Linux sem dependências extras de compilador ou privilégios estendidos além de root).
- Profiling de uso de CPU em tempo real por fração de segundo (o watchdog foca em limites de runtime e memória em intervalos configurados).

## Decisions

### 1. Pipeline Hierárquico de Descarte Rápido (Short-Circuiting)
- **Decisão**: A inspeção de cada PID segue uma ordem estrita de custo de I/O crescente:
  1. `readlink("/proc/<pid>/exe")`:
     - Se retornar erro ou `ENOENT`: trata-se de kernel thread (`kworker`), processo zumbi ou processo já finalizado. **Descarta imediatamente**.
     - Se o caminho iniciar com diretório volátil (`/tmp`, `/dev/shm`, `/var/tmp`): marca violação de segurança imediata.
     - Se o caminho ou nome constar em `ignore_processes`: **descarta imediatamente**.
  2. `std::fs::metadata("/proc/<pid>").st_uid()`:
     - Obtém o UID diretamente do VFS via `fstat` do diretório, sem abrir nenhum arquivo de texto. Se o usuário estiver na lista de ignorados, **descarta imediatamente**.
  3. `/proc/<pid>/statm`:
     - Apenas lido se `max_rss_mb > 0`. Lê 7 inteiros em linha única (buffer stack reutilizável). O 2º valor (`resident`) multiplicado pelo tamanho da página fornece o RSS exato.
  4. `/proc/<pid>/stat`:
     - Apenas lido se `max_runtime_secs > 0` e o processo não foi descartado nos passos anteriores.
- **Racional**: Mais de 85% dos PIDs no Linux são threads de kernel ou serviços essenciais em whitelist. Essa triagem resolve a maior parte dos processos com apenas 1 syscall.
- **Alternativas consideradas**: Ler `/proc/<pid>/status` de cada PID (descartado pelo custo de 1.5 KB de texto formatado pelo kernel por processo).

### 2. Memória Ultraleve via `/proc/<pid>/statm`
- **Decisão**: Usar `/proc/<pid>/statm` em vez de `/proc/<pid>/status` para apurar RSS.
  - O conteúdo de `statm` é conciso: `size resident shared text lib data dirty`.
  - O cálculo do RSS é simplesmente `resident * PAGE_SIZE / (1024 * 1024)` para obter MB.
- **Racional**: `statm` no kernel apenas lê contadores atômicos de `mm_struct`, sem lock contention e com mínimo overhead.
- **Alternativas consideradas**: Ler `VmRSS` em `/proc/<pid>/status` (descartado pelo alto custo de formatação no kernel).

### 3. Cache em Memória de Usuários (`UidResolver`)
- **Decisão**: Criar estrutura `UidResolver` que lê `/etc/passwd` uma única vez no início da execução e popula um `HashMap<u32, String>`. Caso um UID não seja encontrado (ex: usuário recém-criado), realiza consulta preguiçosa (*lazy lookup*) e atualiza o cache.
- **Racional**: Em servidores com centenas de workers de um mesmo usuário (ex: `www-data` ou `nginx`), elimina milhares de leituras repetidas de arquivo em disco.
- **Alternativas consideradas**: Chamar `getpwuid` da libc para cada PID (ainda incorre em syscalls e parsing C desnecessários) ou reler `/etc/passwd` a cada ciclo (descartado).

### 4. Terminação Segura contra PID Recycling e Syscall Direta
- **Decisão**: Substituir `Command::new("kill").arg("-9")` por chamada direta da syscall `libc::kill(pid as i32, libc::SIGKILL)`.
  - Antes de emitir o sinal, validar a consistência do processo:
    1. Conferir se `/proc/<pid>/stat` ainda possui o mesmo `starttime` registrado na detecção.
    2. Se o `starttime` for divergente ou o processo já tiver encerrado, abortar o envio do sinal com aviso de log (`warn!`), impedindo a morte de um processo reciclado legítimo.
- **Racional**: `Command::new` cria um processo filho extra via `fork`/`exec` desnecessariamente. A validação de `starttime` elimina a vulnerabilidade clássica de corrida (*race condition*) do PID wrapping no Linux.
- **Alternativas consideradas**: Uso exclusivo de `pidfd_open` (requer Linux 5.3+; `starttime` é retrocompatível com qualquer versão de kernel).

### 5. Isolamento de I/O Bloqueante via `spawn_blocking`
- **Decisão**: Executar o loop de varredura dentro de `tokio::task::spawn_blocking` em vez de rodar síncrono no loop de eventos do Tokio.
- **Racional**: Leituras em `/proc` não suportam `epoll` assíncrono real. Isolar o trabalho na threadpool bloqueante garante que o loop de eventos de rede, firewall e messenger do `fwbull` permaneça 100% responsivo e com latência sub-milissegundo.

### 6. Zero-Allocation Hot Path
- **Decisão**: Reutilizar buffers de leitura alocados na pilha/stack (ex: `[u8; 256]` para `statm` e caminhos) e métodos de parsing in-place (`from_utf8` sobre slices sem criar novas `String`), alocando estruturas completas de dados apenas para processos que gerarem alertas efetivos.

## Risks / Trade-offs

- **[Risco] Tamanho de página de memória (PAGE_SIZE) diferente de 4096 bytes**:
  - *Mitigação*: Consultar o page size na inicialização via `libc::sysconf(libc::_SC_PAGESIZE)` e armazenar no scanner com fallback seguro para 4096.
- **[Risco] Processos efêmeros que desaparecem durante a leitura (ENOENT)**:
  - *Mitigação*: Tratar erros `NotFound` / `ENOENT` como condição perfeitamente normal e esperada do SO, avançando o loop sem gerar logs de erro ruidosos.
- **[Risco] Alteração dinâmica de `/etc/passwd` durante execução longa**:
  - *Mitigação*: Se um UID não for encontrado no cache do `UidResolver`, disparar recarga sob demanda (*cache miss fallback*).
