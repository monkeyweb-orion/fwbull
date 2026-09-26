## ADDED Requirements

### Requirement: Blindagem de segurança na finalização de processos anômalos
The system SHALL / Ao executar a ação `kill` para processos anômalos, o sistema DEVE recusar o envio de sinais de terminação a identificadores de processo reservados (`pid <= 1`) e MUST verificar o tempo de início do processo (`starttime`) em `/proc/<pid>/stat` para certificar-se de que o PID não foi reciclado pelo sistema operacional antes do envio do sinal.

#### Scenario: Tentativa de terminação de PID reservado
- **WHEN** um evento de anomalia reporta PID menor ou igual a 1 (`pid <= 1`)
- **THEN** o sistema recusa o envio de sinal, registra um erro em log e não executa a terminação.

#### Scenario: Detecção de PID reciclado
- **WHEN** um processo anômalo encerra antes da ação de mitigação e o PID é reatribuído a um processo recém-criado
- **THEN** a verificação de `starttime` detecta a discrepância e aborta o envio de sinal com aviso de segurança em log.
