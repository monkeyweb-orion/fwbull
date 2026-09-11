## Purpose

Garante que endereços IP essenciais, redes confiáveis e gateways nunca sejam bloqueados pelo LFD ou detectores de portscan.

## ADDED Requirements

### Requirement: Isenção de bloqueio para IPs em lista de ignorados
O sistema DEVE consultar a lista de IPs e subredes ignoradas (`ignore_ips` e `csf.ignore` / `ignore.list`) antes de registrar falhas ou acionar qualquer banimento no LFD ou detector de portscan.

#### Scenario: Falha de autenticação originada de IP confiável
- **WHEN** um IP presente na lista de ignorados comete erros de login consecutivos acima de `max_failures`
- **THEN** o LFD registra a falha no log de auditoria mas NÃO aplica o banimento temporário ou permanente.
