## Purpose

Dispatches security events to external alerting channels via HTTP Webhooks and asynchronous script execution hooks.

## Requirements

### Requirement: HTTP Webhook notification delivery
The system SHALL support sending structured JSON event payloads to one or more user-configured HTTP webhook endpoints (such as Discord, Slack, or SIEM endpoints) asynchronously when configured event types trigger.

#### Scenario: Webhook notification on permanent ban
- **WHEN** an IP is escalated to a permanent ban and `webhook_url` is configured in `[notifications]`
- **THEN** the system issues an asynchronous HTTP POST request with the JSON event payload without delaying firewall rule application.

### Requirement: Asynchronous script hook execution
The system SHALL support executing external scripts or binaries (e.g. Python or shell scripts) configured via `on_ban`, `on_unban`, or `on_portscan` hooks, passing event attributes via CLI arguments and environment variables (`FWBULL_EVENT_IP`, `FWBULL_EVENT_TYPE`, `FWBULL_EVENT_SERVICE`, `FWBULL_EVENT_PAYLOAD`).

#### Scenario: Triggering Python script hook on ban
- **WHEN** a temporary ban occurs and `on_ban = "/etc/fwbull/plugins/alert.py --ip {ip}"` is configured
- **THEN** the daemon executes the Python script asynchronously in a background task, passing the IP and formatted arguments.

### Requirement: Non-blocking timeout and failure resilience
The system SHALL enforce execution timeouts on external script hooks and HTTP webhooks so that hanging scripts or unreachable remote servers cannot leak resources or degrade daemon responsiveness.

#### Scenario: Script hook exceeds execution timeout
- **WHEN** an external hook script hangs or runs longer than the configured timeout
- **THEN** the system terminates the script process, logs a warning, and continues daemon operations normally.

### Requirement: Expansão de placeholders e injeção de ambiente para scripts Python
The system SHALL safely expand event placeholders (`{ip}`, `{service}`, `{reason}`, `{ports}`, `{timestamp}`) in external script command strings by sanitizing and escaping shell metacharacters, and inject environment variables (`FWBULL_EVENT_IP`, `FWBULL_EVENT_SERVICE`, `FWBULL_EVENT_REASON`, `FWBULL_EVENT_ACTION`, `FWBULL_EVENT_TIMESTAMP`) into spawned subprocesses to prevent command injection.

#### Scenario: Execução de script Python com múltiplos placeholders
- **WHEN** um banimento temporário é aplicado no IP `198.51.100.1` pelo serviço `sshd` com motivo `Brute-force` e `on_ban = "python3 /etc/fwbull/plugins/alert.py --ip {ip} --service {service} --reason '{reason}'"`
- **THEN** o comando é formatado e executado assincronamente com todos os argumentos preenchidos e variáveis de ambiente disponíveis.

#### Scenario: Sanitização contra injeção de comandos em metadados de eventos
- **WHEN** um evento com campos manipulados contendo metacaracteres de shell (como `;`, `&`, `|`, `` ` ``, ou `$()`) é despachado para um script hook
- **THEN** os placeholders são sanitizados ou escapados de forma segura, impedindo a execução de comandos arbitrários no sistema operacional.

#### Scenario: Notificação de port scan via script com portas afetadas
- **WHEN** uma varredura de portas é detectada e `on_portscan = "python3 /etc/fwbull/plugins/scan_alert.py --ip {ip} --ports '{ports}'"`
- **THEN** o script recebe a lista formatada de portas sondadas e o IP de origem.
