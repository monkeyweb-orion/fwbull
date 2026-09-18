## 1. Configuração e Modelos

- [x] 1.1 Adicionar campos `log_rate_limit` e `log_burst_limit` em `GeneralConfig` com defaults seguros
- [x] 1.2 Adicionar campos `log_rate_limit` e `log_burst_limit` em `PortscanConfig` com defaults seguros

## 2. Compilador de Regras nftables

- [x] 2.1 Atualizar geração de regra de log de pacotes descartados em `RulesetBuilder` para incluir `limit rate` e `burst`
- [x] 2.2 Atualizar geração de regra de log de port scan em `RulesetBuilder` para incluir `limit rate` e `burst`

## 3. Testes e Validação

- [x] 3.1 Adicionar testes unitários em `src/firewall/ruleset.rs` para validar as diretivas de rate limit compiladas
- [x] 3.2 Atualizar `fwbull.toml` e perfis de exemplo com a documentação dos novos parâmetros
- [x] 3.3 Executar validação estrita de conformidade com `openspec validate logging-rate-limits --strict`
