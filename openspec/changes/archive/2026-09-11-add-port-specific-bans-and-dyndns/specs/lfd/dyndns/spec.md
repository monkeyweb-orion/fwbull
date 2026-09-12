## Purpose

Executa a resolução periódica assíncrona de hostnames dinâmicos (DDNS) e sincroniza automaticamente os endereços IP resultantes com as listas de permissão do firewall.

## ADDED Requirements

### Requirement: Resolução periódica e atualização automática de DynDNS
O daemon LFD DEVE executar um worker assíncrono que consulta periodicamente a lista configurada de hostnames de Dynamic DNS (`dyndns_hosts`) em intervalos definidos (`dyndns_interval`), atualizando dinamicamente a lista de permissão/ignore do firewall quando os registros IP de um hostname forem alterados.

#### Scenario: Atualização de IP após mudança no registro DNS dinâmico
- **WHEN** o hostname `admin.dynamic-dns.org` aponta para um novo IP `203.0.113.77` diferente do IP anteriormente cacheado `198.51.100.12`
- **THEN** o worker remove o IP antigo da lista de permissão, adiciona o novo IP `203.0.113.77` no ipset de allow/ignore do firewall e emite um evento de atualização no barramento de eventos.

#### Scenario: Tratamento de falhas temporárias de resolução DNS
- **WHEN** uma consulta DNS para um hostname configurado falha ou expira (timeout)
- **THEN** o worker preserva o último IP válido conhecido sem remover o acesso até que uma nova consulta bem-sucedida ocorra e registra um aviso no log.
