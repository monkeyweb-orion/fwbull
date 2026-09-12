## ADDED Requirements

### Requirement: Regras para portas de knocking e liberação dinâmica
Quando o módulo de Port Knocking estiver ativado, o compilador de ruleset DEVE gerar logs/regras de captura para as portas que compõem as sequências de batida sem abrir as portas no firewall, e criar conjuntos dinâmicos do nftables com suporte a timeout para aberturas temporárias de portas protegidas.

#### Scenario: Geração de sets e regras para knocking
- **WHEN** uma regra de knocking é configurada para proteger a porta 22 com sequência [7000, 8000, 9000]
- **THEN** o ruleset compilado inclui regras permitindo tráfego na porta 22 somente para IPs presentes no set dinâmico de knocking ativo.
