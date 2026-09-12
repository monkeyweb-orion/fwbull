## Context

Com as implementações das Fases 1 (Port-Bans & DynDNS) e 2 (GeoIP & Dirwatch), o `fwbull` protege a borda de rede e o sistema de arquivos. A Fase 3 complementa essa proteção com visibilidade em tempo de execução dos processos do SO (`/proc`) e melhora a experiência de usuários e administradores com o serviço `Messenger`.

## Goals / Non-Goals

**Goals:**
- Implementar varredor periódico assíncrono de processos em Linux (`/proc`).
- Detectar e abortar processos executando de caminhos voláteis (`/tmp`, `/dev/shm`, `/var/tmp`).
- Monitorar e alertar sobre processos com estouro de tempo de execução (`max_runtime_secs`) e consumo de RAM (`max_rss_mb`).
- Suportar lista de exclusão granular (`pignore`) por nome de processo, caminho do executável ou usuário.
- Implementar servidor HTTP minimalista embutido em Rust (usando `tokio::net::TcpListener` assíncrono) para atender a requisições de clientes temporariamente bloqueados.
- Gerar regras nftables de redirecionamento (DNAT/redirect) para portas web de IPs em `temp_deny`.

**Non-Goals:**
- Ser um monitor de performance em tempo real de altíssima frequência como `top`/`htop`/`eBPF profiler` (o watchdog roda a cada intervalo configurado, ex: 60s, com baixíssimo consumo de CPU).
- Servidor web completo de propósito geral (o Messenger é focado exclusivamente em servir a página de aviso de bloqueio).

## Decisions

### 1. Leitura direta de `/proc` sem dependências C externas
- **Decisão**: Percorrer `/proc/<pid>` usando utilitários Rust nativos, lendo `/proc/<pid>/stat`, `/proc/<pid>/status`, `/proc/<pid>/cmdline` e resolvendo `read_link("/proc/<pid>/exe")`.
- **Racional**: Garante zero dependências externas em C, portabilidade total em distribuições Linux e segurança de memória.

### 2. Messenger Server com Tokio TCP Listener nativo
- **Decisão**: Implementar o servidor HTTP do Messenger diretamente sobre `tokio::net::TcpListener`, parseando a requisição HTTP básica e retornando resposta HTTP 200/403 com HTML e CSS modernos inline.
- **Racional**: Não adiciona dependências pesadas de frameworks web e mantém o binário do `fwbull` super leve e com consumo inferior a 20MB de RAM.

### 3. Redirecionamento nftables para IPs em `temp_deny`
- **Decisão**: Se `messenger.enabled = true`, criar chain `prerouting` com regra `tcp dport { 80, 8888 } ip saddr @temp_deny_ipv4 redirect to :8888` ou processar via porta do Messenger.
- **Racional**: Permite que o usuário receba a resposta HTTP antes do descarte total de conexões.

## Risks / Trade-offs

- **[Risco] Terminação acidental de processo legítimo**:
  - *Mitigação*: `kill_process` desativado por padrão (`false` - apenas gera alertas `ProcessAlert`), a menos que explicitamente ativado pelo operador. Além disso, processos em `ignore_processes` nunca são terminados.
