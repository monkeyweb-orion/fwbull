## 1. CLI e Hooks de Alta Disponibilidade (Rust)

- [x] 1.1 Implementar subcomando `fwbull cluster healthcheck` retornando status de integridade do nftables e daemon
- [x] 1.2 Implementar subcomando `fwbull cluster notify --state <master|backup|fault>` para orquestração de transição com keepalived e conntrackd
- [x] 1.3 Implementar subcomando `fwbull cluster verify-parity` para verificação de checksum de ruleset e configuração entre nós

## 2. Exemplo de Configuração e Templates

- [x] 2.1 Criar perfil de produção `examples/profiles/11-high-availability-gateway-cluster.toml` com documentação detalhada
- [x] 2.2 Adicionar templates e exemplos de `keepalived.conf` e `conntrackd.conf` para orquestração com nftables

## 3. Testes de Simulação do Cluster em Rust

- [x] 3.1 Criar suíte de testes `tests/cluster_mesh_simulation.rs` com malha virtual de 3 nós locais
- [x] 3.2 Implementar testes de simulação de tempestade de mensagens, deduplicação e descarte de loops
- [x] 3.3 Implementar testes de tolerância a clock skew e rejeição de ataques de replay e adulteração de HMAC

## 4. Laboratório de Simulação de Caos e Failover no Docker Lab

- [x] 4.1 Criar ambiente `tests/docker-lab/ha/` com Docker Compose composto por 2 nós fwbull (Master e Backup), Cliente e Servidor Alvo
- [x] 4.2 Criar script de teste automatizado `tests/docker-lab/ha/test_failover.sh` simulando terminação abrupta do Master sob fluxo TCP contínuo
- [x] 4.3 Criar script de injeção de caos e partição de rede `tests/docker-lab/ha/chaos_cluster.sh` com perda de pacotes e latência (`tc netem`)
- [x] 4.4 Validar replicação de banimento de IP em cenário de failover imediato

## 5. Documentação e Validação Final

- [x] 5.1 Criar guia de implantação `docs/08-high-availability-cluster.md` com arquitetura, boas práticas e troubleshooting
- [x] 5.2 Executar validação de conformidade com `openspec validate cluster-high-availability --strict`
