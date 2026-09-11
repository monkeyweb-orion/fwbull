## Purpose

Prover mitigação e rate limiting em nível de kernel no subsistema nftables para proteger o host contra ataques de negação de serviço (SYN flood, ICMP flood, excesso de conexões concorrentes e flood de portas).

## ADDED Requirements

### Requirement: Proteção contra SYN Flood
O sistema DEVE permitir configuração de taxa máxima e burst para novos pacotes TCP SYN, descartando pacotes excedentes automaticamente no kernel.

#### Scenario: Rajada excessiva de pacotes SYN
- **WHEN** o volume de pacotes TCP SYN ultrapassar o limite configurado (ex: 100/s com burst de 150)
- **THEN** o kernel nftables descarta os pacotes SYN excedentes sem sobrecarregar a fila de conexões.

### Requirement: Limite de conexões concorrentes por IP (Connlimit)
O sistema DEVE suportar restrição do número de conexões TCP ativas simultâneas por endereço IP em portas específicas.

#### Scenario: IP abrindo conexões simultâneas excessivas
- **WHEN** um único IP tentar abrir mais de 30 conexões ativas na porta 80 ou 443
- **THEN** o firewall descarta novas conexões desse IP enquanto o total ativo exceder o limite.

### Requirement: Limite de taxa de conexões por porta (Portflood)
O sistema DEVE permitir restringir a frequência de novas conexões por IP para portas sensíveis (ex: máximo 5 conexões em 300 segundos na porta SSH).

#### Scenario: Atacante abrindo conexões repetidas rapidamente
- **WHEN** um IP exceder o limite de conexões em uma janela de tempo para uma porta configurada
- **THEN** o firewall bloqueia novas tentativas de conexão desse IP para a referida porta durante a janela.
