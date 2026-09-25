## Purpose

Compila configurações declarativas em formato TOML para instruções de regras nftables e as aplica atomicamente no kernel.

## Requirements

### Requirement: Filtragem declarativa de portas TCP e UDP
O sistema DEVE processar listas de portas e ranges de portas para tráfego de entrada e saída em TCP e UDP (`tcp_in`, `tcp_out`, `udp_in`, `udp_out`), registrando pacotes com prefixo `fwbull-scan: ` quando a detecção de port scan estiver habilitada, e aplicando regras de SYN Flood, Connlimit e Portflood quando configuradas.

#### Scenario: Aplicação de portas permitidas na entrada
- **WHEN** a configuração define `tcp_in = [22, 80, 443]`
- **THEN** o ruleset compilado permite conexões TCP de entrada para as portas 22, 80 e 443 e descarta as demais portas não explicitamente liberadas.

#### Scenario: Suporte a ranges de portas
- **WHEN** a configuração define uma faixa de portas como `tcp_in = ["3000:3050"]` ou `[22, "8000:9000"]`
- **THEN** o ruleset compila as faixas de portas corretamente para as regras do nftables.

#### Scenario: Logging de pacotes para portas fechadas (Portscan)
- **WHEN** a detecção de port scan estiver ativada na configuração
- **THEN** tentativas de novas conexões TCP (`tcp flags syn`) em portas não autorizadas são logadas com prefixo `fwbull-scan: ` antes do descarte.

#### Scenario: Aplicação de rate limiting de SYN Flood
- **WHEN** `synflood.enabled = true`
- **THEN** o ruleset inclui `tcp flags syn limit rate over <rate> burst <burst> packets drop` no início da chain de input.

### Requirement: Modo de teste para prevenção de bloqueio acidental
O sistema DEVE fornecer um modo de teste (`testing_mode = true`) que desativa as regras automaticamente após um intervalo pré-determinado para prevenir perda acidental de acesso SSH por erro de configuração.

#### Scenario: Execução em modo de teste
- **WHEN** o firewall é iniciado com `testing_mode = true`
- **THEN** o sistema programa um timer de rollback para reverter as regras e avisa o operador no log.

### Requirement: Regras dinâmicas para bloqueios seletivos por porta
O compilador de ruleset DEVE gerar regras de firewall que interceptam pacotes combinando os sets de IPs banidos por porta com as portas de destino configuradas antes da avaliação das portas permitidas (`tcp_in`, `udp_in`).

#### Scenario: Compilação de regras de bloqueio seletivo
- **WHEN** o firewall é iniciado com suporte a bloqueio seletivo
- **THEN** o ruleset compilado inclui regras descartando conexões com origem no set de IPs banidos seletivos para suas respectivas portas de destino.

### Requirement: Regras de filtragem baseadas em conjuntos GeoIP
O compilador de ruleset DEVE gerar sets e regras de filtragem baseadas em país (`cc_deny_ipv4`, `cc_deny_ipv6`, `cc_allow_ipv4`, `cc_allow_ipv6`) antes da avaliação das regras gerais de portas, descartando imediatamente tráfego de países em `cc_deny`.

#### Scenario: Compilação de regras de descarte por país
- **WHEN** a configuração define países na lista `cc_deny`
- **THEN** o ruleset compilado inclui regras `ip saddr @cc_deny_ipv4 drop` e `ip6 saddr @cc_deny_ipv6 drop` na chain de input.

### Requirement: Redirecionamento de tráfego HTTP para o serviço Messenger
Quando o serviço Messenger estiver ativado, o compilador de ruleset DEVE gerar regras de redirecionamento na tabela NAT/Chain prerouting ou input para direcionar tráfego HTTP/HTTPS originado de IPs temporariamente banidos para a porta local do serviço Messenger em vez do descarte silencioso.

#### Scenario: Redirecionamento de conexões de IPs em temp_deny
- **WHEN** um IP presente no set `temp_deny_ipv4` tenta conectar na porta TCP 80 e `messenger.enabled = true`
- **THEN** a conexão é redirecionada para a porta interna do serviço Messenger.

### Requirement: Regras para portas de knocking e liberação dinâmica
Quando o módulo de Port Knocking estiver ativado, o compilador de ruleset DEVE gerar logs/regras de captura para as portas que compõem as sequências de batida sem abrir as portas no firewall, e criar conjuntos dinâmicos do nftables com suporte a timeout para aberturas temporárias de portas protegidas.

#### Scenario: Geração de sets e regras para knocking
- **WHEN** uma regra de knocking é configurada para proteger a porta 22 com sequência [7000, 8000, 9000]
- **THEN** o ruleset compilado inclui regras permitindo tráfego na porta 22 somente para IPs presentes no set dinâmico de knocking ativo.

### Requirement: Compilação de regras de encaminhamento e interfaces de container
O compilador de ruleset SHALL gerar regras na chain `forward` para filtragem de ameaças e permissão de interfaces de containers (`docker0`, `br-*`, `cni0`, `flannel.*`, `cali*`, `tun*`, `tailscale*`), além de regras derivadas de presets de cluster.

#### Scenario: Compilação da chain forward com proteção ativa
- **WHEN** a configuração do firewall estiver ativa com suporte a containers
- **THEN** o ruleset compilado inclui regras na chain `forward` avaliando primeiro os sets de banimento e descartando conexões proibidas antes de permitir o tráfego das bridges locais.

#### Scenario: Compilação de regras de presets de cluster
- **WHEN** um preset de cluster estiver ativo com uma lista de nós definida
- **THEN** o ruleset compilado cria sets de IPs de nós do cluster e gera regras na chain de input permitindo portas e protocolos do cluster exclusivamente para esses nós.

### Requirement: Limitação de taxa de logs de descarte e varredura (Log Rate Limiting)
The system SHALL compile packet drop logs and port scan logs with native nftables rate limiting (`limit rate <rate> burst <burst> packets`) according to `log_rate_limit` and `log_burst_limit` configuration parameters to prevent Log-induced Denial of Service (Log DoS).

#### Scenario: Compilação de log de pacotes descartados com limit rate
- **WHEN** `log_dropped_packets = true`, `log_rate_limit = "10/minute"` e `log_burst_limit = 5`
- **THEN** o compilador de regras gera a instrução `limit rate 10/minute burst 5 packets log prefix "<prefix>" level warn` na chain de descarte.

#### Scenario: Compilação de log de detecção de port scan com limit rate
- **WHEN** `portscan.enabled = true`, `portscan.log_rate_limit = "10/minute"` e `portscan.log_burst_limit = 5`
- **THEN** o compilador de regras gera a instrução `tcp flags syn limit rate 10/minute burst 5 packets log prefix "<prefix>" level warn` na chain de input.

### Requirement: Bloqueio explícito de portas e filtragem de saída (Outbound)
O compilador de ruleset SHALL suportar regras declarativas de bloqueio explícito de portas na entrada (`tcp_deny_in`, `udp_deny_in`) e na saída (`tcp_deny_out`, `udp_deny_out`), além de modo estrito de filtragem de saída (`filter_outbound = true`).

#### Scenario: Bloqueio explícito de saída com política accept padrão
- **WHEN** `filter_outbound = false` e `tcp_deny_out = [80, 443]`
- **THEN** a chain de output é gerada com `policy accept;` e inclui a instrução de descarte `tcp dport { 80, 443 } drop`.

#### Scenario: Filtragem estrita de saída (Default Drop)
- **WHEN** `filter_outbound = true` e `tcp_out = [22, 53]`
- **THEN** a chain de output é gerada com `policy drop;`, liberando apenas loopback (`oif "lo"`), conexões `established,related`, ICMP (`icmp_out`) e as portas declaradas em `tcp_out` e `udp_out`.

#### Scenario: Bloqueio explícito prioritário na entrada
- **WHEN** `tcp_deny_in = [23, 8080]`
- **THEN** a chain de input inclui a regra prioritária `tcp dport { 23, 8080 } drop`.

### Requirement: Geração eficiente de transações de conjuntos massivos (Zero-Allocation Streaming)
O compilador de ruleset SHALL serializar elementos de conjuntos de grande porte (como listas GeoIP e feeds de Threat Intelligence) diretamente no fluxo de saída de transação do nftables de forma contínua, sem materializar coleções intermediárias de strings no heap ou invocar concatenações transitórias em memória.

#### Scenario: Transação de recarga GeoIP sem alocação intermediária
- **WHEN** uma lista de países com milhares de sub-redes for compilada em transação de recarga GeoIP
- **THEN** os elementos CIDR são formatados diretamente no buffer do script nftables sem criação de vetores temporários `Vec<String>`.

#### Scenario: Transação de Threat Feeds em lotes de streaming
- **WHEN** múltiplos feeds de inteligência de ameaças com dezenas de milhares de IPs forem sincronizados
- **THEN** a serialização divide os elementos em blocos delimitados no buffer de saída sem duplicação de buffers de texto.
