## ADDED Requirements

### Requirement: Subcomando de gerenciamento e inspeção de Threat Intelligence (fwbull threat)
The system SHALL / O sistema DEVE fornecer o grupo de subcomandos `fwbull threat` com as operações `status` e `sync` para inspeção e controle manual das listas de IPs maliciosos.

#### Scenario: Consulta de estado do threat intelligence
- **WHEN** o operador executa `fwbull threat status`
- **THEN** o sistema exibe o status operacional do subsistema (habilitado/desabilitado), feeds ativos, contagem de subnets IPv4/IPv6 ativas no kernel, data/hora do último sync e caminho/tamanho do cache local.

#### Scenario: Sincronização manual forçada via CLI
- **WHEN** o operador executa `fwbull threat sync`
- **THEN** o sistema dispara o download imediato dos feeds configurados, atualiza os sets do nftables e o cache em disco, e exibe o resumo de subnets atualizadas no terminal.
