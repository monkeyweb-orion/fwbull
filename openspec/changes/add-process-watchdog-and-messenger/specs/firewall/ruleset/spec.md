## ADDED Requirements

### Requirement: Redirecionamento de tráfego HTTP para o serviço Messenger
Quando o serviço Messenger estiver ativado, o compilador de ruleset DEVE gerar regras de redirecionamento na tabela NAT/Chain prerouting ou input para direcionar tráfego HTTP/HTTPS originado de IPs temporariamente banidos para a porta local do serviço Messenger em vez do descarte silencioso.

#### Scenario: Redirecionamento de conexões de IPs em temp_deny
- **WHEN** um IP presente no set `temp_deny_ipv4` tenta conectar na porta TCP 80 e `messenger.enabled = true`
- **THEN** a conexão é redirecionada para a porta interna do serviço Messenger.
