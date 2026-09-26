## Purpose

Identifica tentativas falhas de login e extrai com precisão o endereço IP de origem a partir de padrões regex em linhas de log.

## Requirements

### Requirement: Reconhecimento de padrões de falha de autenticação
O sistema DEVE processar linhas de log através de padrões de expressões regulares para identificar falhas no serviço SSH (ex: senha incorreta, usuário inválido, desconexões prematuras durante autenticação).

#### Scenario: Detecção de senha incorreta no SSH
- **WHEN** a linha contém `Failed password for root from 198.51.100.22 port 45678 ssh2`
- **THEN** o detector identifica o evento como falha de autenticação e extrai o IP `198.51.100.22`.

#### Scenario: Detecção de usuário inválido no SSH
- **WHEN** a linha contém `Invalid user admin from 203.0.113.88 port 54321`
- **THEN** o detector identifica o evento e extrai o IP `203.0.113.88`.

### Requirement: Suporte a regras de regex customizadas configuráveis
O detector LFD DEVE permitir a injeção e avaliação de regras de expressões regulares customizadas definidas pelo usuário na configuração TOML, extraindo o endereço IP atacante através do grupo de captura nomeado `(?P<ip>...)` ou `(?<ip>...)`.

#### Scenario: Detecção via regra de regex customizada de servidor Web
- **WHEN** uma linha de log corresponde a uma regex customizada configurada contendo `(?P<ip>...)` (ex: tentativa de acesso ao `wp-login.php` ou `/xmlrpc.php`)
- **THEN** o detector extrai o IP capturado e despacha um evento de falha associado ao nome da regra customizada.

### Requirement: Associação de portas de serviço às detecções de falha
O detector LFD DEVE associar as portas de serviço alvo (`ports`) ao evento de falha detectado para permitir que o subsistema de escalonamento e o firewall apliquem bloqueios seletivos apenas nas portas relevantes.

#### Scenario: Detecção com portas de serviço vinculadas
- **WHEN** um detector para o watcher `sshd` com portas `[22]` detecta uma falha de autenticação
- **THEN** o evento de detecção gerado inclui as portas `[22]` como metadados do alvo para decisão de bloqueio seletivo ou global.

### Requirement: Proteção contra IP spoofing em cabeçalhos HTTP
The system SHALL NOT / O detector LFD NÃO DEVE utilizar cabeçalhos HTTP não autenticados (`X-Forwarded-For`, `X-Real-IP`) como regra de detecção padrão para extração de endereços IP de atacantes, prevenindo que atacantes remotos forjem cabeçalhos em requisições para induzir o banimento no firewall de endereços IP de vítimas inocentes.

#### Scenario: Linha de log com cabeçalho X-Forwarded-For arbitrário
- **WHEN** uma requisição web gera falha ou código 404 e contém cabeçalho `X-Forwarded-For` arbitrário nos logs
- **THEN** o detector descarta ou ignora o cabeçalho não autenticado para fins de aplicação de banimento, evitando negação de serviço contra IPs de terceiros.

#### Scenario: Detecção de IP direto na camada de transporte
- **WHEN** uma requisição web gera falhas consecutivas e o log registra o IP de conexão real do cliente
- **THEN** o detector extrai o IP de conexão real e aplica a contagem de falhas normalmente.

