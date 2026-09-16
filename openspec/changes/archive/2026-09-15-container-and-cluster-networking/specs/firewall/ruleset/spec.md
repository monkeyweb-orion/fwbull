## ADDED Requirements

### Requirement: Compilação de regras de encaminhamento e interfaces de container
O compilador de ruleset SHALL gerar regras na chain `forward` para filtragem de ameaças e permissão de interfaces de containers (`docker0`, `br-*`, `cni0`, `flannel.*`, `cali*`, `tun*`, `tailscale*`), além de regras derivadas de presets de cluster.

#### Scenario: Compilação da chain forward com proteção ativa
- **WHEN** a configuração do firewall estiver ativa com suporte a containers
- **THEN** o ruleset compilado inclui regras na chain `forward` avaliando primeiro os sets de banimento e descartando conexões proibidas antes de permitir o tráfego das bridges locais.

#### Scenario: Compilação de regras de presets de cluster
- **WHEN** um preset de cluster estiver ativo com uma lista de nós definida
- **THEN** o ruleset compilado cria sets de IPs de nós do cluster e gera regras na chain de input permitindo portas e protocolos do cluster exclusivamente para esses nós.
