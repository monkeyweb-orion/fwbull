## Context

Com a conclusão das Fases 1 a 3, o `fwbull` opera como um firewall corporativo completo com LFD, DynDNS, GeoIP, Dirwatch, Process Watchdog e Messenger. A Fase 4 estende o sistema para suporte a ambientes multi-nós cooperativos (Cluster Mesh) e controle avançado de acesso oculto (Port Knocking).

## Goals / Non-Goals

**Goals:**
- Implementar sincronização de estado distribuído (bans temporários e permanentes) entre nós do cluster via UDP assíncrono com autenticação HMAC-SHA256.
- Implementar proteção anti-replay e deduplicação de mensagens distribuídas.
- Implementar motor nativo de Port Knocking em Rust para abertura dinâmica e temporária de portas sensíveis.
- Integrar os módulos ao `EventBus` e expor seus status consolidados via CLI.

**Non-Goals:**
- Não pretende ser um sistema de consenso de escrita pesada como Raft ou etcd (o modelo de mesh é de replicação de eventos de segurança eventual e de baixa latência).
- Não substitui VPNs completas (Port Knocking é uma camada de defesa em profundidade para camuflagem de serviços expostos).

## Decisions

### 1. Protocolo UDP com Envelope Assinado por HMAC-SHA256
- **Decisão**: Utilizar UDP assíncrono (`tokio::net::UdpSocket`) com envelopes contendo `node_id`, `msg_id`, `timestamp`, `action` (payload do ban) e `signature` (HMAC-SHA256 da chave compartilhada `cluster_secret`).
- **Racional**: UDP garante entrega instantânea e sem overhead de handshake TLS ou conexões TCP persistentes entre nós. O HMAC-SHA256 garante integridade e autenticidade contra spoofing ou adulteração.
- **Alternativas consideradas**: gRPC/HTTP2 (muito pesado, adiciona latência e dependências) ou WireGuard (requer configuração de kernel externa).

### 2. Janela Anti-Replay e Cache de Deduplicação
- **Decisão**: Manter um cache em memória com os últimos 10.000 `msg_id` processados e validar se o `timestamp` está dentro da janela de tolerância de relógio (ex: ±30 segundos).
- **Racional**: Previne ataques de repetição (replay attacks) de atacantes tentando re-injetar pacotes de banimento antigos capturados na rede.

### 3. Motor de Port Knocking com Rastreamento em Memória
- **Decisão**: O daemon escuta assincronamente nas portas configuradas na sequência de batidas. Um `KnockTracker` armazena o progresso de cada IP. Ao completar a sequência correta dentro de `window_secs`, o IP é adicionado temporariamente ao set `allow_ipv4` do nftables com timeout automático (`open_secs`).
- **Racional**: Elimina a necessidade de ferramentas externas como `knockd` ou scripts customizados em Python, mantendo tudo integrado e nativo no binário do `fwbull`.

## Risks / Trade-offs

- **[Risco] Dessincronização de relógios no cluster**:
  - *Mitigação*: Janela de tolerância de timestamp configurável (`clock_skew_secs = 30`) e recomendação de NTP ativo nos nós.
- **[Risco] Perda de pacotes UDP em redes com perda**:
  - *Mitigação*: Opção de retransmissão ou broadcast para todos os peers e sincronização sob demanda.
