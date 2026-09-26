## Purpose

Monitora a criação e execução de processos no sistema operacional em tempo real para detectar comportamentos anômalos, como binários executados a partir de diretórios temporários ou binários deletados em disco.

## Requirements

### Requirement: Detecção de processos em diretórios proibidos
O sistema DEVE monitorar a execução de novos processos e identificar quando um executável é iniciado a partir de diretórios temporários ou não autorizados configurados (ex: `/tmp`, `/var/tmp`, `/dev/shm`, `/run/user`).

#### Scenario: Execução em diretório /tmp detectada
- **WHEN** um processo com PID `1234` é executado apontando para `/tmp/miner`
- **THEN** o monitor de processos identifica a violação de caminho proibido e dispara a ação configurada para o evento.

#### Scenario: Execução em diretório permitido
- **WHEN** um processo com PID `5678` é executado apontando para `/usr/bin/nginx`
- **THEN** o monitor de processos valida o caminho e não gera alerta de anomalia.

### Requirement: Detecção de binários deletados em execução
O sistema DEVE detectar quando um processo em execução tem seu arquivo binário subjacente marcado como removido do sistema de arquivos (`deleted`).

#### Scenario: Executável apagado após inicialização
- **WHEN** a resolução do executável de um processo ativo termina com ` (deleted)` (ex: `/tmp/malware (deleted)`)
- **THEN** o monitor identifica a condição de binário deletado e aciona os mecanismos de alerta ou mitigação.

### Requirement: Filtragem por lista de permissões (Whitelist)
O sistema DEVE permitir a configuração de listas de exceção por caminhos de binários (`ignore_paths`), nomes de executáveis (`ignore_executables`) ou usuários/UIDs (`ignore_users`).

#### Scenario: Processo correspondente à whitelist de usuários
- **WHEN** um processo é iniciado por um usuário listado em `ignore_users` (ex: `root`)
- **THEN** o evento é ignorado sem emissão de alertas ou ações punitivas.

#### Scenario: Processo correspondente à whitelist de caminhos
- **WHEN** um executável casa com um padrão glob configurado em `ignore_paths` (ex: `/usr/libexec/*`)
- **THEN** a verificação de anomalia é dispensada para a instância do processo.

### Requirement: Ações de resposta configuráveis
O sistema DEVE suportar ações de resposta parametrizáveis (`log`, `alert`, `kill`) mediante a identificação de uma anomalia de processo.

#### Scenario: Ação configurada como log
- **WHEN** uma anomalia é detectada e a ação configurada é `log`
- **THEN** o sistema emite um log estruturado em nível `WARN` com os detalhes do PID, executável, UID e linha de comando, sem finalizar o processo.

#### Scenario: Ação configurada como kill
- **WHEN** uma anomalia é detectada e a ação configurada é `kill`
- **THEN** o sistema emite o log de alerta e envia sinal de terminação (`SIGKILL`) ao PID infrator.

### Requirement: Blindagem de segurança na finalização de processos anômalos
The system SHALL / Ao executar a ação `kill` para processos anômalos, o sistema DEVE recusar o envio de sinais de terminação a identificadores de processo reservados (`pid <= 1`) e MUST verificar o tempo de início do processo (`starttime`) em `/proc/<pid>/stat` para certificar-se de que o PID não foi reciclado pelo sistema operacional antes do envio do sinal.

#### Scenario: Tentativa de terminação de PID reservado
- **WHEN** um evento de anomalia reporta PID menor ou igual a 1 (`pid <= 1`)
- **THEN** o sistema recusa o envio de sinal, registra um erro em log e não executa a terminação.

#### Scenario: Detecção de PID reciclado
- **WHEN** um processo anômalo encerra antes da ação de mitigação e o PID é reatribuído a um processo recém-criado
- **THEN** a verificação de `starttime` detecta a discrepância e aborta o envio de sinal com aviso de segurança em log.

