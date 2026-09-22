# Cloudflare Edge WAF Integration Specification

## Purpose

Integração com a API v4 da Cloudflare para bloqueio de endereços IP maliciosos diretamente na borda (Edge / IP Access Rules / Custom WAF Rules), impedindo que o tráfego ofensivo atinja a infraestrutura de origem.

## Requirements

### Requirement: Sincronização de bans com a API Cloudflare
Quando ativado (`[cloudflare.enabled = true]`), o fwbull DEVE / The system SHALL enviar requisições de criação de regras de acesso (IP Access Rules) à API da Cloudflare para cada evento de banimento (temporário ou permanente) gerado pelo LFD ou portscan, respeitando a seguinte hierarquia de alvos:
1. Se o evento de segurança contiver uma zona Cloudflare associada ao watcher (`cloudflare_zone_id`), a regra DEVE ser criada especificamente nessa zona.
2. Se nenhuma zona de watcher for informada e `account_id` estiver configurado, a regra DEVE ser criada no nível de conta (`account_id`), protegendo todas as zonas da conta.
3. Se nenhuma zona de watcher for informada e `zone_ids` estiver configurado, o fwbull DEVE despachar a criação da regra em paralelo para cada zona listada.

#### Scenario: Banimento de atacante com token de API
- **WHEN** um ban é registrado para o IP `203.0.113.88` e o `api_token` está configurado
- **THEN** o fwbull envia `POST /client/v4/zones/{zone_id}/firewall/access_rules/rules` com `mode: "block"` e autenticação Bearer.

#### Scenario: Banimento com múltiplas zonas (zone_ids)
- **WHEN** um ban é registrado para o IP `203.0.113.88` e `zone_ids = ["zone1", "zone2"]` está configurado sem zona específica de watcher
- **THEN** o fwbull despacha requisições `POST /client/v4/zones/{zone_id}/firewall/access_rules/rules` em paralelo para cada zona e armazena os respectivos identificadores de regra.

#### Scenario: Banimento com escopo de conta (account_id)
- **WHEN** um ban é registrado e `account_id` está configurado sem zona específica de watcher
- **THEN** o fwbull envia uma única requisição `POST /client/v4/accounts/{account_id}/firewall/access_rules/rules` com `mode: "block"`, protegendo todas as zonas da conta simultaneamente.

#### Scenario: Banimento direcionado por watcher com cloudflare_zone_id
- **WHEN** um ban é disparado por um watcher que possui `cloudflare_zone_id = "zone_site_a"`
- **THEN** o fwbull envia a requisição de bloqueio exclusivamente para `zone_site_a`, mesmo que `account_id` ou `zone_ids` globais estejam configurados.

### Requirement: Desbloqueio e limpeza de regras expiradas
O subsistema DEVE / The system SHALL rastrear e persistir os identificadores (`rule_id`) retornados pela Cloudflare em arquivo de estado em disco para permitir a remoção (`DELETE`) de todas as regras associadas ao IP em cada zona ou conta quando o ban expirar ou for removido manualmente, mesmo após reinicialização do daemon.

#### Scenario: Expiração de ban temporário
- **WHEN** o ban temporário do IP expira no fwbull
- **THEN** o worker envia `DELETE /client/v4/zones/{zone_id}/firewall/access_rules/rules/{rule_id}` para a Cloudflare.

#### Scenario: Expiração de ban temporário com persistência
- **WHEN** o ban temporário de um IP expira no fwbull após o daemon ter sido reiniciado
- **THEN** o worker carrega os identificadores salvos no arquivo de estado e envia requisições `DELETE` correspondentes para cada zona ou conta na Cloudflare.

### Requirement: Resiliência e não-bloqueio local
Falhas de autenticação, rate-limit ou indisponibilidade na API da Cloudflare NÃO DEVEM interromper nem atrasar a aplicação das regras locais no kernel (`nftables`).

#### Scenario: Falha de conectividade ou resposta 5xx da Cloudflare
- **WHEN** uma chamada de API da Cloudflare falha por erro de rede ou timeout
- **THEN** o fwbull registra o erro em log como aviso e mantém as regras locais no nftables ativas normalmente.

### Requirement: Proteção de Origem (Origin Cloaking)
Quando ativado (`[cloudflare.origin_protection.enabled = true]`), o fwbull DEVE / The system SHALL obter periodicamente os blocos oficiais de IPv4 e IPv6 da Cloudflare e configurar o backend `nftables` para permitir tráfego nas portas web (`web_ports`, ex: 80, 443) exclusivamente a partir desses endereços de proxy, descartando conexões diretas.

#### Scenario: Bloqueio de tráfego direto à origem
- **WHEN** um pacote TCP destinado à porta 80 ou 443 é recebido com IP de origem não pertencente aos proxies oficiais da Cloudflare
- **THEN** o firewall descarta (`drop`) o pacote na cadeia `INPUT`.

#### Scenario: Sincronização automática de faixas de IP da Cloudflare
- **WHEN** o serviço de sincronização de origem atinge o intervalo agendado (`update_interval_hours`)
- **THEN** o fwbull baixa as listas atualizadas de `https://www.cloudflare.com/ips-v4` e `ips-v6` e atualiza o set `@cf_proxies` em tempo de execução sem reiniciar o firewall.


