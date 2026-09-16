## Purpose

Inspeciona processos em execução no host Linux, coleta sockets de rede em escuta e cruza com a configuração de regras do firewall para auditar a cobertura e segurança de portas.

## Requirements

### Requirement: Coleta de sockets e processos em escuta
O sistema DEVE ler os sockets nos estados de escuta (LISTEN / UDP) a partir do subsistema `/proc/net` do Linux, identificando o protocolo, porta, IP de bind, PID e nome do processo responsável.

#### Scenario: Serviço ouvindo em porta TCP
- **WHEN** um serviço como OpenSSH ou Nginx está escutando na porta 22 ou 80
- **THEN** o coletor identifica o socket, endereço de bind, PID e nome do executável sem depender de comandos externos.

### Requirement: Diagnóstico de cobertura e alertas de segurança
O sistema DEVE classificar a situação de cada serviço em relação às regras do firewall (`ALLOWED`, `BLOCKED`, `LOCAL_ONLY`, `UNUSED_ALLOW`).

#### Scenario: Serviço exposto em porta bloqueada
- **WHEN** um processo escuta em `0.0.0.0:8080` e a porta 8080 não consta em `tcp_in`
- **THEN** o analisador marca o status como `BLOCKED` e alerta o administrador de que o serviço está ativo porém inacessível externamente.

#### Scenario: Porta permitida sem serviço ativo
- **WHEN** a porta 443 consta em `tcp_in` mas nenhum processo está ouvindo nela
- **THEN** o analisador sinaliza a porta como `UNUSED_ALLOW`.

### Requirement: Enriquecimento de sockets de containers na auditoria
O sistema SHALL detectar quando processos escutando em portas pertencem ao runtime de containers (como `docker-proxy`) e enriquecer a saída de auditoria com nome do container, ID e imagem correspondente.

#### Scenario: Diagnóstico de porta mapeada via docker-proxy
- **WHEN** um serviço está escutando na porta 8080 gerenciado por `docker-proxy` e o socket do Docker estiver acessível
- **THEN** o relatório de auditoria exibe o nome do container associado, imagem utilizada e o status de liberação da porta no firewall.

