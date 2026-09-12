## ADDED Requirements

### Requirement: Regras dinâmicas para bloqueios seletivos por porta
O compilador de ruleset DEVE gerar regras de firewall que interceptam pacotes combinando os sets de IPs banidos por porta com as portas de destino configuradas antes da avaliação das portas permitidas (`tcp_in`, `udp_in`).

#### Scenario: Compilação de regras de bloqueio seletivo
- **WHEN** o firewall é iniciado com suporte a bloqueio seletivo
- **THEN** o ruleset compilado inclui regras descartando conexões com origem no set de IPs banidos seletivos para suas respectivas portas de destino.
