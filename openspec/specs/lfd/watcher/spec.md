## Purpose

Provê leitura e streaming assíncrono de arquivos de log no Linux sem bloqueio de threads, com suporte automático à rotação de logs pelo logrotate.

## Requirements

### Requirement: Streaming em tempo real com tolerância a logrotate
O sistema DEVE ler continuamente novas linhas anexadas ao arquivo de log configurado e detectar quando o arquivo for rotacionado ou truncado, reabrindo o arquivo sem interrupção do monitoramento.

#### Scenario: Nova linha gravada no log
- **WHEN** uma nova linha de log de autenticação é adicionada ao arquivo
- **THEN** o watcher processa a linha imediatamente e a despacha para o detector.

#### Scenario: Rotação de arquivo pelo logrotate
- **WHEN** o arquivo monitorado é movido/renomeado e um novo arquivo vazio é criado
- **THEN** o watcher detecta a mudança de descritor/tamanho e continua monitorando o novo arquivo sem travar ou perder novos eventos.

### Requirement: Suporte a múltiplos watchers de log simultâneos
O daemon LFD DEVE ser capaz de inicializar e executar múltiplos watchers assíncronos concorrentes, cada um monitorando um caminho de arquivo de log distinto com seu próprio buffer, tolerância a logrotate e parâmetros de rate limit.

#### Scenario: Execução concorrente de múltiplos arquivos de log
- **WHEN** a configuração define múltiplos watchers em `[[lfd.watchers]]`
- **THEN** o daemon instancia uma task assíncrona independente para cada arquivo configurado, processando eventos em paralelo sem interferência mútua.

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
