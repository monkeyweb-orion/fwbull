## Context

Implementação de auditoria de portas de rede ativas no Linux correlacionadas com a configuração do firewall `fwbull.toml`.

## Goals / Non-Goals

**Goals:**
- Parser de pseudo-arquivos de rede do kernel Linux (`/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/udp`, `/proc/net/udp6`).
- Associação de socket inode com o PID e nome do processo correspondente em `/proc/[pid]/`.
- Algoritmo de correlação com as listas de portas `tcp_in` e `udp_in` da configuração.
- Formatação em tabela no terminal com alertas claros para o administrador.

**Non-Goals:**
- Scanner de rede remoto (o foco é inspeção local do host via procfs).

## Decisions

### 1. Leitura direta de `/proc/net`
- **Decisão**: Em vez de invocar comandos externos como `ss` ou `netstat`, o `fwbull` lê diretamente o procfs em Rust puro. Isso garante performance instantânea, zero dependências externas e baixo consumo de memória.
