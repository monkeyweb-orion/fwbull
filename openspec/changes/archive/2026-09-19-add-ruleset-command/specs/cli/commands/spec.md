## ADDED Requirements

### Requirement: Subcomando de inspeção de regras e tabela nftables (fwbull ruleset)
The system SHALL / O sistema DEVE fornecer o subcomando `fwbull ruleset` (com aliases `rules` e `show`) para exibir a tabela nftables ativa no kernel, com suporte a saída em texto legível ou JSON, e filtro por chain.

#### Scenario: Visualização da tabela ativa completa
- **WHEN** o operador executa `fwbull ruleset`
- **THEN** o sistema consulta o backend do nftables e exibe a tabela completa carregada no kernel com todas as chains, regras e sets ativos.

#### Scenario: Visualização em formato JSON
- **WHEN** o operador executa `fwbull ruleset --json`
- **THEN** o sistema emite o JSON estruturado nativo do nftables correspondente à tabela do firewall.

#### Scenario: Filtragem por chain específica
- **WHEN** o operador executa `fwbull ruleset --chain input`
- **THEN** o sistema exibe apenas as regras associadas à chain especificada.

#### Scenario: Consulta de tabela inativa
- **WHEN** o operador executa `fwbull ruleset` mas o firewall não está ativo no kernel
- **THEN** o sistema retorna uma mensagem informando que a tabela não foi encontrada e sugere iniciar o firewall via `fwbull start`.
