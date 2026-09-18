## Context

O `fwbull` opera como um firewall de host baseado em Linux utilizando `nftables`. Para operação em cluster de alta disponibilidade (HA) com gateway redundante, o subsistema do kernel (Netfilter/conntrack) gerencia o rastreamento stateful de conexões. Este design estabelece como o `fwbull` integra-se aos utilitários padrão `keepalived` (VRRP) e `conntrackd` (sincronização L4), provê comandos de ciclo de vida e implementa simulações completas de cluster em Rust e Docker.

## Goals / Non-Goals

**Goals:**
- Prover comandos CLI dedicados (`fwbull cluster notify`, `fwbull cluster healthcheck`, `fwbull cluster verify-parity`) para acoplamento limpo com o `keepalived`.
- Entregar perfil de produção completo (`examples/profiles/11-high-availability-gateway-cluster.toml`) e templates de `keepalived.conf` e `conntrackd.conf`.
- Fornecer suíte completa de testes de simulação de cluster em Rust (multi-nó virtual, clock skew, replay, deduplicação) e Docker Compose (failover com carga TCP sem reset de conexão e injeção de caos via `tc netem`).

**Non-Goals:**
- Reimplementar o protocolo de IP Virtual (VRRP) dentro do binário do fwbull em Rust (o `keepalived` já faz isso com confiabilidade de nível kernel).
- Reimplementar a replicação de pacotes brutos de conntrack L4 em Rust (o `conntrackd` via Netlink trata isso nativamente).

## Decisions

### Decisão 1: Arquitetura em Camadas (Keepalived + Conntrackd + fwbull Mesh)
- **Escolha:** Usar `keepalived` para failover de VIP (VRRP) e `conntrackd` no modo FTFW para replicação de sessões TCP/UDP do kernel, enquanto o `fwbull` gerencia regras nftables e sincroniza bans via UDP Mesh autenticado (HMAC-SHA256).
- **Alternativa Considerada:** Implementar um protocolo de consenso completo (como Raft embutido no fwbull). Foi descartada para manter o footprint de memória (< 15MB RSS) e evitar complexidade desnecessária em topologias simples de 2 nós ativo/passivo.

### Decisão 2: Subcomando `notify` com Ações Determinísticas
- **Escolha:** Quando o keepalived assume estado Master, executa `fwbull cluster notify --state master`, que dispara `conntrackd -c` (comita as conexões do cache local para o kernel ativo) e valida integridade dos sets nftables.
- **Alternativa Considerada:** Monitorar interfaces de rede via polling em thread de background. Descartada por ser reativa com latência; a chamada de hook do keepalived é instantânea e orientada a eventos.

### Decisão 3: Estrutura de Testes de Simulação em 2 Níveis
- **Nível 1 (Rust In-Memory / Localhost UDP):** `tests/cluster_mesh_simulation.rs` instancia múltiplos `ClusterMeshWorker` em portas efêmeras, testando tempestade de mensagens, deduplicação, ataques de replay e adulteração de assinatura HMAC.
- **Nível 2 (Docker Lab HA):** `tests/docker-lab/ha/` cria um ambiente multi-container com 2 nós fwbull, 1 cliente gerador de carga persistente e 1 servidor de destino, testando failover com `kill -9` no Master e verificando zero pacotes RST no tráfego ativo.

## Risks / Trade-offs

- **[Risco] Tráfego Assimétrico em Ativo/Ativo** → Mitigado ao recomendar primariamente a arquitetura Ativo/Passivo para gateways fwbull, onde apenas o Master ativo recebe e roteia tráfego.
- **[Risco] Conntrackd Buffer Overflow sob Carga Extrema** → Mitigado documentando o dimensionamento correto dos buffers `netlink` e `conntrackd.conf` no guia de HA.
- **[Risco] Dessincronia de Ruleset entre Nós** → Mitigado através do comando `fwbull cluster verify-parity` que valida hashes SHA256 do ruleset compilado.
