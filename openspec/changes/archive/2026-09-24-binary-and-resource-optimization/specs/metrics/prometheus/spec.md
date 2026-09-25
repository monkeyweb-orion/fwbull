## MODIFIED Requirements

### Requirement: Coleta de métricas de firewall e conjuntos nftables
O subsistema de métricas DEVE contabilizar com exatidão a quantidade total de regras ativas, elementos em sets de permissão (`fwbull_allow_ips_total`), negação permanente (`fwbull_deny_ips_total`), bans temporários ativos (`fwbull_temp_deny_ips_active`) e contadores de pacotes/bytes dropados, mantendo contadores atualizados em memória de forma atômica ou realizando sincronizações pontuais de baixo custo sem execução contínua de subprocessos frequentes.

#### Scenario: Contabilização de bans ativos
- **WHEN** há 5 IPs temporariamente bloqueados e 10 IPs permanentemente bloqueados
- **THEN** a resposta inclui `fwbull_temp_deny_ips_active 5` e `fwbull_deny_ips_total 10`.

#### Scenario: Atualização eficiente de métricas de conjuntos
- **WHEN** bans temporários ou definitivos são adicionados ou expirados no firewall
- **THEN** as métricas correspondentes são atualizadas atomicamente em memória sem disparar processos concorrentes repetitivos de consulta via `nft`.
