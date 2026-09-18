## MODIFIED Requirements

### Requirement: Pacote Debian nativo (.deb)
The system SHALL provide native `.deb` package generation containing all compiled binaries (`fwbull`, `fwbulltop`, `fwbull-api`), default configuration files, systemd unit files, manual pages, and shell autocompletions, automatically enabling and starting the service on install.

#### Scenario: Instalação limpa do pacote .deb
- **WHEN** o administrador executa `dpkg -i fwbull_*.deb` ou `apt install ./fwbull_*.deb` em um sistema Debian/Ubuntu/Mint
- **THEN** os executáveis são instalados em `/usr/sbin/`, o arquivo `/etc/fwbull/fwbull.toml` é criado se não existir, os arquivos systemd são registrados e o serviço `fwbull.service` é habilitado e iniciado automaticamente.

#### Scenario: Atualização de versão do pacote .deb
- **WHEN** uma nova versão do `.deb` é instalada sobre uma versão existente com `/etc/fwbull/fwbull.toml` customizado
- **THEN** a configuração modificada pelo usuário é preservada, os novos binários e units são atualizados e o serviço é reiniciado sem perda de estado do firewall.

#### Scenario: Remoção e purga do pacote .deb
- **WHEN** o administrador executa `apt remove fwbull` ou `apt purge fwbull`
- **THEN** os serviços do systemd são parados e desabilitados antes da remoção dos binários, e na purga os diretórios `/etc/fwbull` e `/var/lib/fwbull` são removidos.
