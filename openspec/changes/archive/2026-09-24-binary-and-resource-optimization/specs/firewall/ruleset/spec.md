## ADDED Requirements

### Requirement: Geração eficiente de transações de conjuntos massivos (Zero-Allocation Streaming)
O compilador de ruleset SHALL serializar elementos de conjuntos de grande porte (como listas GeoIP e feeds de Threat Intelligence) diretamente no fluxo de saída de transação do nftables de forma contínua, sem materializar coleções intermediárias de strings no heap ou invocar concatenações transitórias em memória.

#### Scenario: Transação de recarga GeoIP sem alocação intermediária
- **WHEN** uma lista de países com milhares de sub-redes for compilada em transação de recarga GeoIP
- **THEN** os elementos CIDR são formatados diretamente no buffer do script nftables sem criação de vetores temporários `Vec<String>`.

#### Scenario: Transação de Threat Feeds em lotes de streaming
- **WHEN** múltiplos feeds de inteligência de ameaças com dezenas de milhares de IPs forem sincronizados
- **THEN** a serialização divide os elementos em blocos delimitados no buffer de saída sem duplicação de buffers de texto.
