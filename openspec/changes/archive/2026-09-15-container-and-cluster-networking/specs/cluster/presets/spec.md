## Purpose

Fornece perfis e presets de portas e protocolos de rede para orquestradores de containers e clusters (Docker Swarm, K3s, Kubernetes), restringindo portas de controle estritamente a nós confiáveis.

## ADDED Requirements

### Requirement: Aplicação declarativa de presets de cluster
O sistema SHALL disponibilizar presets pré-configurados de portas e protocolos para Docker Swarm, K3s e Kubernetes através do bloco `[cluster_profile]`, liberando automaticamente as portas necessárias somente para os endereços IP listados em `nodes`.

#### Scenario: Ativação do preset Docker Swarm
- **WHEN** a configuração define `preset = "docker-swarm"` com nós `["10.0.0.1", "10.0.0.2"]`
- **THEN** o compilador de regras libera as portas `2377/tcp`, `7946/tcp`, `7946/udp`, `4789/udp` e protocolo `ip protocol esp` exclusivamente originados dos IPs dos nós definidos.

#### Scenario: Ativação do preset K3s / Kubernetes
- **WHEN** a configuração define `preset = "k3s"` com nós autorizados
- **THEN** o compilador de regras libera a porta da API `6443/tcp`, `10250/tcp` (Kubelet), `2379:2380/tcp` (etcd) e `8472/udp` (Flannel VXLAN) restritas aos nós do cluster.

#### Scenario: Rejeição de tráfego de nós não autorizados para portas de controle
- **WHEN** um host externo não cadastrado na lista de nós do cluster tenta conectar em uma porta restrita do preset
- **THEN** o firewall bloqueia a conexão conforme as políticas padrão de descarte da chain de input.
