## ADDED Requirements

### Requirement: Enriquecimento de sockets de containers na auditoria
O sistema SHALL detectar quando processos escutando em portas pertencem ao runtime de containers (como `docker-proxy`) e enriquecer a saída de auditoria com nome do container, ID e imagem correspondente.

#### Scenario: Diagnóstico de porta mapeada via docker-proxy
- **WHEN** um serviço está escutando na porta 8080 gerenciado por `docker-proxy` e o socket do Docker estiver acessível
- **THEN** o relatório de auditoria exibe o nome do container associado, imagem utilizada e o status de liberação da porta no firewall.
