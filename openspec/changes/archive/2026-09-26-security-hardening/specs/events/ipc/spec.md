## ADDED Requirements

### Requirement: Verificação de privilégios e controle de acesso no socket IPC
The system SHALL / O servidor IPC DEVE verificar a identidade do processo cliente conectado via credenciais do peer do socket UNIX (`SO_PEERCRED` / `ucred`), rejeitando conexões de processos não pertencentes ao superusuário (`uid != 0`), e MUST aplicar permissões restritas de arquivo e diretório (`0600` em `/run/fwbull` com permissão `0700`), proibindo fallbacks de socket em diretórios globais compartilhados como `/tmp`.

#### Scenario: Processo não-privilegiado tenta enviar comandos de controle
- **WHEN** um processo local em execução com UID diferente de zero (`uid != 0`) tenta se conectar ou emitir comandos no socket de controle
- **THEN** o servidor IPC rejeita a conexão imediatamente sem executar o comando solicitado.

#### Scenario: Processo root envia comandos de controle legítimos
- **WHEN** um utilitário administrativo executando como root (`uid == 0`) envia comando no socket `/run/fwbull/control.sock`
- **THEN** o servidor IPC valida as credenciais com sucesso e processa o comando.
