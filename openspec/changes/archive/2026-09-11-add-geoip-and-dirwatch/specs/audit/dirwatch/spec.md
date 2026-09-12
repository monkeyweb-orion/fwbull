## Purpose

Monitora diretórios voláteis e temporários em tempo real para identificar a criação de arquivos maliciosos, scripts e binários executáveis.

## ADDED Requirements

### Requirement: Monitoramento em tempo real de diretórios voláteis
O subsistema de auditoria DEVE monitorar os diretórios configurados (`/tmp`, `/dev/shm`, `/var/tmp`) em tempo real através de notificações do sistema de arquivos (`inotify`) para identificar a criação ou modificação de arquivos executáveis ELF ou scripts com extensões potencialmente perigosas (`.php`, `.py`, `.sh`, `.pl`, `.cgi`, `.so`).

#### Scenario: Detecção de binário ELF criado em diretório temporário
- **WHEN** um novo arquivo com formato binário executável ELF ou script executável é gravado no diretório `/tmp`
- **THEN** o watcher detecta a criação do arquivo, registra um alerta de segurança e emite um evento estruturado `ExploitDetected` no barramento de eventos.

### Requirement: Ação automática de quarentena de arquivos suspeitos
O sistema DEVE permitir a execução automática de quarentena (remoção de permissões de execução `0000` ou exclusão) quando um arquivo suspeito for detectado e a opção de quarentena estiver habilitada na configuração.

#### Scenario: Aplicação de quarentena em script não autorizado
- **WHEN** a criação de um script `.php` ou binário é detectada em `/dev/shm` com `quarantine = true`
- **THEN** o watcher remove as permissões de leitura/execução do arquivo imediatamente (`chmod 0000`) para impedir a sua execução.
