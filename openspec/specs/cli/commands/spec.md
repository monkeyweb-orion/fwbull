## Purpose

Interface de linha de comando para operadores e daemons gerenciarem o ciclo de vida do firewall, modificarem regras e inspecionarem o estado atual.

## Requirements

### Requirement: Comandos de controle de ciclo de vida
O sistema DEVE fornecer comandos claros para iniciar (`start`), parar (`stop`), reiniciar (`restart`), verificar o estado (`status`) e auditar serviços/portas (`audit` / `check-ports`).

#### Scenario: Consulta de status
- **WHEN** o usuário executa `fwbull status`
- **THEN** o sistema exibe se a tabela `inet fwbull` está ativa, quantidade de regras e número de IPs bloqueados/permitidos.

#### Scenario: Execução de auditoria de portas
- **WHEN** o usuário executa `fwbull audit`
- **THEN** o sistema exibe uma tabela detalhada com todos os processos, portas em escuta, IPs de bind e status de cobertura pelo firewall.

### Requirement: Comandos de manipulação rápida de IPs
O sistema DEVE prover opções de linha de comando para adicionar ou remover IPs nas listas de permissão, bloqueio permanente e bloqueio temporário com anotação de comentário/motivo.

#### Scenario: Bloqueio permanente de IP via CLI
- **WHEN** o usuário executa `fwbull --deny 192.0.2.1 "Tentativa de ataque"`
- **THEN** o IP 192.0.2.1 é adicionado ao set de bloqueio do nftables e persistido na lista de negação com o comentário fornecido.

#### Scenario: Bloqueio temporário de IP via CLI
- **WHEN** o usuário executa `fwbull --temp-deny 198.51.100.2 3600 "Brute force detectado"`
- **THEN** o IP é adicionado ao set temporário com expiração de 3600 segundos.
