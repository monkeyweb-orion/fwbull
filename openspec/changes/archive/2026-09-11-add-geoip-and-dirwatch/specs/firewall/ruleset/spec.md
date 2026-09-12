## ADDED Requirements

### Requirement: Regras de filtragem baseadas em conjuntos GeoIP
O compilador de ruleset DEVE gerar sets e regras de filtragem baseadas em país (`cc_deny_ipv4`, `cc_deny_ipv6`, `cc_allow_ipv4`, `cc_allow_ipv6`) antes da avaliação das regras gerais de portas, descartando imediatamente tráfego de países em `cc_deny`.

#### Scenario: Compilação de regras de descarte por país
- **WHEN** a configuração define países na lista `cc_deny`
- **THEN** o ruleset compilado inclui regras `ip saddr @cc_deny_ipv4 drop` e `ip6 saddr @cc_deny_ipv6 drop` na chain de input.
