## Purpose

Permite a filtragem e bloqueio de tráfego de rede com base no país de origem dos endereços IP (GeoIP).

## ADDED Requirements

### Requirement: Bloqueio e permissão de países por código ISO
O firewall DEVE suportar listas de países bloqueados (`cc_deny`) e permitidos (`cc_allow`) por código ISO 3166-1 alpha-2, carregando as faixas CIDR correspondentes em sets otimizados do firewall para descarte imediato de conexões originadas de países proibidos.

#### Scenario: Bloqueio de pacotes de país na lista cc_deny
- **WHEN** um pacote com IP de origem pertencente a um país listado em `cc_deny` (ex: `CN`, `RU`) chega ao firewall
- **THEN** o firewall descarta o pacote através do set `cc_deny_ipv4` ou `cc_deny_ipv6` antes da avaliação das portas permitidas.

### Requirement: Restrição geográfica de portas específicas
O firewall DEVE permitir restringir portas de serviço específicas (`cc_allow_ports`) para que apenas conexões originadas de países explicitamente autorizados consigam acessar essas portas.

#### Scenario: Acesso SSH restrito por país
- **WHEN** a configuração define `cc_allow_ports` com a porta 22 restrita ao país `BR`
- **THEN** conexões na porta 22 TCP são aceitas apenas se o IP de origem pertencer ao Brasil, sendo descartadas para os demais países.
