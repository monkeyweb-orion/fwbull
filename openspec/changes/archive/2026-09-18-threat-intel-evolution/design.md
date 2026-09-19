## Context

O fwbull possui um worker assíncrono em `src/threat_intel/sync.rs` que baixa feeds HTTP e aplica subnets aos sets `threat_feed_ipv4` e `threat_feed_ipv6` no nftables.
Restrições essenciais:
- Manter o consumo de memória RAM RSS < 15MB.
- Não introduzir bibliotecas pesadas de parsing ou runtime.
- Atualização sem interrupção de conexões ativas no kernel.

## Goals / Non-Goals

**Goals:**
- Prover persistência local atômica em disco (`/var/lib/fwbull/threat_intel.cache`) para carregamento inicial em < 10ms.
- Implementar circuit breaker para evitar esvaziamento acidental do kernel em caso de falhas parciais ou totais de rede.
- Adicionar novos feeds curados de alta confiança e baixo falso positivo por padrão no `fwbull.toml`.
- Disponibilizar interface CLI `fwbull threat status` e `fwbull threat sync`.

**Non-Goals:**
- Deep Packet Inspection (DPI L7) ou decodificação de payloads HTTP/TLS.
- Criação de programas eBPF de captura de pacotes nesta etapa (o foco é a confiabilidade e amplitude das listas no nftables).

## Decisions

### 1. Formato do Cache Local em Disco
- **Decisão**: Salvar o cache em arquivo texto simples com cabeçalho de metadados (`# fwbull-threat-cache-v1 | timestamp | v4_count | v6_count`) seguido de um CIDR por linha (`1.2.3.0/24`).
- **Alternativas consideradas**:
  - *SQLite / RocksDB*: Descartado por adicionar dependências binárias e overhead de RAM excessivo para apenas listas de subnets.
  - *JSON comprimido*: Descartado pela complexidade desnecessária de serialização. O formato texto de CIDRs é trivial, legível e de parsing ultra-rápido via `BufReader`.

### 2. Mecanismo do Circuit Breaker
- **Decisão**: Se o total de subnets válidas obtidas após a sincronização de todos os feeds for zero, mas o cache local ou o kernel possuía registros válidos, o worker **aborta o flush** do nftables e emite um alerta `error!("Circuit breaker triggered: all feeds empty/failed. Preserving active kernel sets")`.
- **Alternativas consideradas**:
  - *Flush cego*: Comportamento atual que pode deixar o servidor desprotegido caso os servidores dos feeds fiquem offline simultaneamente.

### 3. Comunicação da CLI com o Daemon (`fwbull threat sync`)
- **Decisão**: Reutilizar o socket Unix IPC existente (`/run/fwbull/events.sock`) enviando uma mensagem de comando JSON `{"action": "threat_sync"}`. Caso o daemon não esteja em execução, a CLI pode opcionalmente executar um sync standalone direto e aplicar no nftables se tiver permissões de root.
- **Alternativas consideradas**:
  - *Sinal POSIX (ex: SIGUSR1)*: Descartado por não permitir retorno de status ou resposta detalhada no terminal.

## Risks / Trade-offs

- **[Tamanho do Cache em Disco]** → Mesmo com 100.000 subnets, um arquivo de texto com CIDRs consome menos de 2 MB em `/var/lib/fwbull/`, perfeitamente seguro para qualquer disco.
- **[Atraso em Downloads Lentos]** → O download é assíncrono em background (Tokio) com timeout estrito de 15s por feed e não bloqueia o loop principal do firewall nem o processamento de pacotes.
