## Why

Operar o `fwbull` em ambientes corporativos e de missão crítica exige resiliência contra falhas de hardware ou indisponibilidade de nós sem interrupção de tráfego e sem perda do estado de segurança. Embora o kernel Linux (`conntrackd` + `keepalived`) forneça os alicerces de sincronização de sessões TCP e IP Virtual (VIP), o `fwbull` precisa integrar-se nativamente a esse ecossistema através de hooks de ciclo de vida, verificação de saúde, consistência de regras e uma suíte rigorosa de testes de simulação de cluster.

## What Changes

- **Hooks de Ciclo de Vida e Failover**: Novo subcomando `fwbull cluster notify --state <master|backup|fault>` para coordenar o commit de estados no conntrackd e modo de operação do firewall.
- **Healthcheck para VRRP**: Subcomando `fwbull cluster healthcheck` retornando exit codes para integração com o `vrrp_script` do Keepalived.
- **Verificação de Paridade de Regras**: Subcomando `fwbull cluster verify-parity` para validar paridade e integridade de hashes do ruleset entre os nós do cluster.
- **Perfil de Produção HA**: Novo perfil exemplo `examples/profiles/11-high-availability-gateway-cluster.toml` com documentação e templates para Keepalived e Conntrackd.
- **Suíte de Testes de Simulação de Cluster**:
  - Testes unitários/integração em Rust (`tests/cluster_mesh_simulation.rs`) simulando múltiplos nós virtuais, tempestades de pacotes, clock skew e ataques de replay.
  - Laboratório de Caos e Alta Disponibilidade Docker (`tests/docker-lab/ha/`) simulando failover ativo/passivo sob carga TCP contínua com injeção de perda de pacotes e latência (`tc netem`).

## Capabilities

### New Capabilities
- `cluster/ha`: Fornece comandos de healthcheck, notificação de transição de estado de VIP (Master/Backup/Fault), verificação de paridade de regras e presets de rede para integração com Keepalived e Conntrackd.

### Modified Capabilities
- `testing/docker-lab`: Expande o ambiente de testes em containers para suportar simulação de topologias de cluster HA com 2 nós em failover, injeção de caos de rede e validação de persistência de conexões TCP e bans.

## Impact

- **CLI (`src/cli/`)**: Novos comandos sob o namespace `cluster`.
- **Exemplos e Documentação**: Adição do perfil `11-high-availability-gateway-cluster.toml` e guias de implantação de HA.
- **Testes (`tests/`)**: Novos testes de simulação em Rust e ambiente de testes HA no Docker Lab.
