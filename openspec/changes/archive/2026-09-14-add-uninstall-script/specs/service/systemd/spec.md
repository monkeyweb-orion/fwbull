## ADDED Requirements

### Requirement: Script de desinstalação segura e remoção de serviço
The system SHALL provide a `scripts/uninstall.sh` script for automated uninstallation of `fwbull`, capable of stopping and disabling the systemd service, flushing active firewall tables, removing installed binaries, shell autocompletions, and man pages, and supporting full cleanup flags (`--purge`) as well as non-interactive execution (`-y` / `--yes`).

#### Scenario: Desinstalação padrão preservando configurações
- **WHEN** o administrador executa `scripts/uninstall.sh` sem argumentos de purge
- **THEN** o serviço do systemd é parado e desabilitado, as tabelas do nftables são removidas, os arquivos binários, man pages e autocompleções são excluídos, enquanto os diretórios `/etc/fwbull` e `/var/lib/fwbull` são preservados.

#### Scenario: Desinstalação completa com purge
- **WHEN** o administrador executa `scripts/uninstall.sh --purge` ou confirma a exclusão interativa
- **THEN** todos os artefatos do sistema, incluindo os diretórios de configuração `/etc/fwbull` e dados `/var/lib/fwbull`, são completamente removidos do host.

#### Scenario: Execução não-root bloqueada
- **WHEN** um usuário não-root executa `scripts/uninstall.sh`
- **THEN** o script aborta a execução com mensagem de erro clara e código de saída diferente de zero.
