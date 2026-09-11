## Purpose

Identifica tentativas falhas de login e extrai com precisão o endereço IP de origem a partir de padrões regex em linhas de log.

## ADDED Requirements

### Requirement: Reconhecimento de padrões de falha de autenticação
O sistema DEVE processar linhas de log através de padrões de expressões regulares para identificar falhas no serviço SSH (ex: senha incorreta, usuário inválido, desconexões prematuras durante autenticação).

#### Scenario: Detecção de senha incorreta no SSH
- **WHEN** a linha contém `Failed password for root from 198.51.100.22 port 45678 ssh2`
- **THEN** o detector identifica o evento como falha de autenticação e extrai o IP `198.51.100.22`.

#### Scenario: Detecção de usuário inválido no SSH
- **WHEN** a linha contém `Invalid user admin from 203.0.113.88 port 54321`
- **THEN** o detector identifica o evento e extrai o IP `203.0.113.88`.
