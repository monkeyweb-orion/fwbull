## MODIFIED Requirements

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
