## Context

O `fwbull` disponibiliza o despachante assíncrono `ScriptDispatcher` (`src/events/script.rs`) para disparar scripts arbitrários em resposta a eventos de segurança do firewall (bans, unbans, port scans). Para fornecer demonstrações de qualidade e um modelo de extensibilidade claro, este design formaliza o ecossistema de plugins Python através de perfis de produção dedicados, plugins padrão para plataformas populares (Discord/Slack/SIEM) e streaming de eventos via Unix Domain Socket.

## Goals / Non-Goals

**Goals:**
- Fornecer perfil de produção demonstrativo `examples/profiles/12-python-security-automation.toml`.
- Criar plugins Python funcionais e prontos para uso em `examples/plugins/` (Discord/Slack, SIEM/Elasticsearch, IPC Stream Consumer).
- Criar documentação técnica detalhada em `docs/09-python-plugins-and-extensibility.md`.

**Non-Goals:**
- Embutir interpretador CPython (libpython) dentro do binário Rust do fwbull (para manter footprint < 15MB e evitar GIL).

## Decisions

### Decisão 1: Execução Não-Bloqueante com Subprocessos e IPC
- **Escolha:** Usar `tokio::process::Command` para scripts de disparo imediato (on_ban/on_unban) e Unix Domain Sockets (`/var/run/fwbull/events.sock`) para daemons Python de alto volume.
- **Justificativa:** Garante isolamento completo entre o ciclo de vida do firewall e os scripts de terceiros, prevenindo que falhas em scripts Python afetem a segurança do host.

### Decisão 2: Suporte Dual (Argumentos CLI + Variáveis de Ambiente)
- **Escolha:** Injetar dados tanto via substituição de placeholders na linha de comando quanto via variáveis de ambiente (`FWBULL_EVENT_*`).
- **Justificativa:** Permite que scripts simples leiam `sys.argv` ou `os.environ` conforme a preferência do desenvolvedor.

## Risks / Trade-offs

- **[Risco] Scripts Python Bloqueantes ou Lentos** → Mitigado com timeouts obrigatórios configurados via `script_timeout_secs` e limite de concorrência (`max_concurrent_scripts`).
