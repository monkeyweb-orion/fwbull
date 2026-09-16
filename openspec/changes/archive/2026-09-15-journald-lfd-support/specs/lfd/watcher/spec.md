## ADDED Requirements

### Requirement: Suporte nativo a streaming de logs via systemd-journald
O sistema SHALL fornecer um coletor assíncrono para streaming de eventos de log a partir do `systemd-journald` com filtros por units e executáveis (`sshd`, `dovecot`, `postfix`), convertendo os eventos para formato compatível com os detectores do LFD sem necessidade de arquivos intermediários em disco.

#### Scenario: Streaming de eventos de autenticação do journald
- **WHEN** o backend journald estiver ativo e o serviço SSH registrar uma tentativa de login com falha
- **THEN** o watcher recebe o evento em tempo real via stream assíncrono e despacha a linha para o detector do LFD.

#### Scenario: Auto-recuperação do stream do journald
- **WHEN** o processo de coleta do journald for interrompido ou o daemon journald reiniciar
- **THEN** o watcher restabelece automaticamente o stream após um breve intervalo sem derrubar o daemon `fwbull`.

### Requirement: Detecção e seleção automática de backend de logs
O sistema SHALL avaliar a disponibilidade de arquivos físicos (`/var/log/auth.log`, `/var/log/secure`) e do runtime do `systemd-journald`, selecionando automaticamente o backend apropriado quando configurado como `backend = "auto"`.

#### Scenario: Host moderno sem rsyslog
- **WHEN** `backend = "auto"` e nem `/var/log/auth.log` nem `/var/log/secure` existirem no disco, mas o journald estiver disponível
- **THEN** o sistema ativa automaticamente o coletor do journald e registra a seleção no log de inicialização.

#### Scenario: Host tradicional com rsyslog
- **WHEN** `backend = "auto"` e `/var/log/auth.log` existir no disco
- **THEN** o sistema seleciona o backend de arquivo físico preservando compatibilidade com sistemas tradicionais.
