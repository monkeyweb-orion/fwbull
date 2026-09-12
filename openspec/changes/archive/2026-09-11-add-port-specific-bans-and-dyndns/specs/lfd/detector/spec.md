## ADDED Requirements

### Requirement: Associação de portas de serviço às detecções de falha
O detector LFD DEVE associar as portas de serviço alvo (`ports`) ao evento de falha detectado para permitir que o subsistema de escalonamento e o firewall apliquem bloqueios seletivos apenas nas portas relevantes.

#### Scenario: Detecção com portas de serviço vinculadas
- **WHEN** um detector para o watcher `sshd` com portas `[22]` detecta uma falha de autenticação
- **THEN** o evento de detecção gerado inclui as portas `[22]` como metadados do alvo para decisão de bloqueio seletivo ou global.
