## Purpose

Provides local Unix Domain Socket interfaces for real-time event streaming and dynamic firewall command execution from external plugins and daemons.

## Requirements

### Requirement: Unix Domain Socket event streaming
The system SHALL optionally open a Unix Domain Socket (e.g. `/run/fwbull/events.sock`) that streams newline-delimited JSON (NDJSON) security events to connected local client processes.

#### Scenario: Python daemon streaming events in real time
- **WHEN** a local Python daemon connects to `/run/fwbull/events.sock`
- **THEN** the daemon receives each new security event as an NDJSON line as soon as it is emitted on the event bus.

### Requirement: Unix Domain Socket control interface
The system SHALL optionally open a Unix Domain Socket control interface (e.g. `/run/fwbull/control.sock`) allowing authenticated local processes to submit dynamic ban, unban, or status query commands.

#### Scenario: External detector submitting dynamic ban command
- **WHEN** an external custom detector sends a JSON command `{"action": "temp_ban", "ip": "203.0.113.5", "seconds": 3600, "comment": "API abuse"}` to the control socket
- **THEN** `fwbull` applies the temporary ban to the firewall and returns a JSON acknowledgment `{"status": "ok"}`.

### Requirement: Verificação de privilégios e controle de acesso no socket IPC
The system SHALL / O servidor IPC DEVE verificar a identidade do processo cliente conectado via credenciais do peer do socket UNIX (`SO_PEERCRED` / `ucred`), rejeitando conexões de processos não pertencentes ao superusuário (`uid != 0`), e MUST aplicar permissões restritas de arquivo e diretório (`0600` em `/run/fwbull` com permissão `0700`), proibindo fallbacks de socket em diretórios globais compartilhados como `/tmp`.

#### Scenario: Processo não-privilegiado tenta enviar comandos de controle
- **WHEN** um processo local em execução com UID diferente de zero (`uid != 0`) tenta se conectar ou emitir comandos no socket de controle
- **THEN** o servidor IPC rejeita a conexão imediatamente sem executar o comando solicitado.

#### Scenario: Processo root envia comandos de controle legítimos
- **WHEN** um utilitário administrativo executando como root (`uid == 0`) envia comando no socket `/run/fwbull/control.sock`
- **THEN** o servidor IPC valida as credenciais com sucesso e processa o comando.

