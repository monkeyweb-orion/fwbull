## ADDED Requirements

### Requirement: Suíte de simulação de Alta Disponibilidade (HA) e Failover no Docker Lab
The system SHALL provide an automated Docker Compose testing environment (`tests/docker-lab/ha/`) composed of two fwbull nodes with keepalived and conntrackd, a client container, and a target destination container, supporting network chaos injection and TCP connection state validation.

#### Scenario: Simulação de failover TCP stateful contínuo
- **WHEN** um cliente mantém uma conexão TCP contínua através do IP Virtual (VIP) e o nó Master primário sofre terminação abrupta (`docker kill`)
- **THEN** o nó Backup assume o VIP em menos de 1 segundo, comita o estado conntrack sincronizado e a conexão TCP do cliente prossegue sem interrupção nem reset de socket (RST).

#### Scenario: Simulação de propagação de ban em failover
- **WHEN** um nó Master aplica um banimento em um IP atacante e ocorre um failover imediato para o nó Backup
- **THEN** as requisições subsequentes do atacante contra o novo Master são rejeitadas de imediato, confirmando a replicação do ban via cluster mesh.

#### Scenario: Simulação de degradação e partição de rede no cluster
- **WHEN** uma partição temporária ou latência/perda de pacotes é injetada no link de sincronização via `tc netem`
- **THEN** o cluster descarta pacotes fora da janela anti-replay, e ao restaurar o enlace o sistema reconverge os estados sem entrar em loop de mensagens.
