## Context

O `fwbull` gera regras de firewall para `nftables` via `src/firewall/ruleset.rs`. Atualmente, ao ativar `log_dropped_packets` ou `portscan.enabled`, o compilador gera diretivas `log prefix "..." level warn` sem limitador de taxa. Durante tempestades de pacotes, isso pode degradar a performance do sistema através de Log DoS. Este design estabelece o suporte declarativo a `limit rate` e `burst` nas regras de log do `nftables`.

## Goals / Non-Goals

**Goals:**
- Adicionar os parâmetros `log_rate_limit` e `log_burst_limit` em `GeneralConfig` e `PortscanConfig`.
- Atualizar a compilação de regras no `src/firewall/ruleset.rs` para incluir a expressão `limit rate <rate> burst <burst> packets` antes de `log prefix`.
- Garantir defaults seguros (`"10/minute"`, burst `5`).

**Non-Goals:**
- Implementar limitação de logs em nível de userspace no daemon (o kernel trata isso com menor custo e zero overhead).

## Decisions

### Decisão 1: Token Bucket Nativo do nftables
- **Escolha:** Utilizar a primitiva `limit rate <rate> burst <burst> packets` diretamente na regra do `nftables`.
- **Alternativa Considerada:** Implementar um filtro de rate limit no userspace dentro do `LogWatcher`. Descartada porque o problema de I/O e CPU do Log DoS ocorre no momento em que o kernel grava o log no buffer de printk/journald.

### Decisão 2: Defaults Balanceados ("10/minute", burst 5)
- **Escolha:** Definir `"10/minute"` com burst de 5 pacotes como valor padrão.
- **Justificativa:** É suficiente para alertar operadores sobre novas varreduras ou tentativas de conexão em portas fechadas sem poluir o journald nem consumir I/O em ataques volumétricos.

## Risks / Trade-offs

- **[Risco] Sintaxe Inválida de Rate no TOML** → Mitigado com parsing e validação preventiva no carregamento da configuração (aceitando formatos `X/second`, `X/minute`, `X/hour`, `X/day`).
