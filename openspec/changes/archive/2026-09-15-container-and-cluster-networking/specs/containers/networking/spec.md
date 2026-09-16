## Purpose

Gerencia regras da chain FORWARD e integração com interfaces de bridge de containers para permitir tráfego legítimo de containers e aplicar proteção contra ameaças.

## ADDED Requirements

### Requirement: Gerenciamento inteligente da chain FORWARD para containers
O sistema SHALL configurar a chain `forward` na tabela `inet fwbull` com prioridade netfilter `-10`, inspecionando e filtrando tráfego roteado antes do processamento por daemons de container (como Docker ou CNI).

#### Scenario: Aplicação de banimento no tráfego encaminhado
- **WHEN** um pacote com IP de origem presente nos sets de banimento (`deny_ipv4`, `temp_deny_ipv4`, `threat_feed_ipv4`) for destinado a uma porta mapeada em um container
- **THEN** o firewall descarta o pacote na chain `forward` antes que a regra DNAT do Docker/CNI o encaminhe para o container.

#### Scenario: Permissão de tráfego de saída e inter-container
- **WHEN** um container envia tráfego para a internet ou para outro container através de interfaces bridge reconhecidas (`docker0`, `br-*`, `cni0`, `flannel.*`, `cali*`, `tun*`, `tailscale*`)
- **THEN** o firewall permite o encaminhamento dos pacotes mantendo conectividade de saída e resolução de DNS.

### Requirement: Detecção de redes de containers e proteção contra banimento indevido
O sistema SHALL identificar subnets e interfaces de bridge de containers locais para evitar que o LFD ou regras automáticas bloqueiem IPs de gateway de containers (como `172.17.0.1` ou `10.42.0.1`).

#### Scenario: Tentativa de bloqueio de IP de bridge
- **WHEN** um evento de segurança for disparado tendo como origem o IP de um gateway de bridge interno
- **THEN** o sistema ignora o banimento do gateway interno e registra um aviso no log recomendando a análise de cabeçalhos de proxy reverso.
