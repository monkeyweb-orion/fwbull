## ADDED Requirements

### Requirement: Unidades de serviço e timers systemd para relatórios periódicos
The system SHALL / O sistema DEVE fornecer um template de serviço systemd `fwbull-report@.service` e timers associados (`fwbull-report-daily.timer`, `fwbull-report-weekly.timer`, `fwbull-report-monthly.timer`, `fwbull-report-semiannual.timer`, `fwbull-report-annual.timer`) para automação nativa do disparo periódico de relatórios no Linux.

#### Scenario: Execução agendada via systemd timer
- **WHEN** um timer habilitado (como `fwbull-report-weekly.timer`) atinge sua janela de ativação
- **THEN** o systemd inicia a unidade de serviço `fwbull-report@weekly.service`, que invoca `/usr/sbin/fwbull-report dispatch --period weekly` e encerra após a conclusão.

#### Scenario: Ativação seletiva de timers pelo operador
- **WHEN** o administrador executa `systemctl enable --now fwbull-report-daily.timer`
- **THEN** o systemd agenda a execução diária do despachante de relatórios no horário predefinido sem necessidade de rodar daemons adicionais residentes em memória.
