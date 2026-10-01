## Purpose

Fornecer empacotamento nativo em formatos Debian (.deb) e Red Hat (.rpm) para instalação, atualização e desinstalação padronizadas do fwbull com gerenciamento de ciclo de vida de serviços e arquivos de configuração.

## Requirements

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

### Requirement: Pacote RPM nativo (.rpm)
The system SHALL provide native `.rpm` package generation compatible with RHEL, Fedora, Rocky Linux, AlmaLinux, and openSUSE distributions, supporting systemd macros and configuration preservation.

#### Scenario: Instalação do pacote .rpm
- **WHEN** o administrador executa `rpm -i fwbull-*.rpm` ou `dnf install ./fwbull-*.rpm`
- **THEN** os binários, unidades systemd, manpages e autocompletions são instalados e o serviço systemd é registrado via macro `%systemd_post`.

#### Scenario: Atualização preservando configurações no RPM
- **WHEN** o administrador atualiza o pacote RPM via `rpm -U` ou `dnf upgrade`
- **THEN** o arquivo `/etc/fwbull/fwbull.toml` marcado como `%config(noreplace)` não sobrescreve as regras e ajustes existentes do usuário.

#### Scenario: Desinstalação do pacote .rpm
- **WHEN** o pacote é desinstalado via `rpm -e fwbull` ou `dnf remove fwbull`
- **THEN** o serviço do systemd é parado e desabilitado através de `%systemd_preun`.

### Requirement: Automação unificada de geração de pacotes
The system SHALL provide a unified build and packaging script capable of compiling release binaries, generating shell completion files for bash, zsh, and fish, and invoking deb and rpm package generators.

#### Scenario: Execução do script de build de pacotes
- **WHEN** o mantenedor executa `bash packaging/build_packages.sh`
- **THEN** os binários são compilados em modo release, as autocompleções são geradas em `target/completions/` e os pacotes `.deb` e `.rpm` são construídos nos diretórios de saída correspondentes quando as ferramentas estiverem disponíveis.

### Requirement: Inclusão do executável e timers de relatório nos pacotes nativos
The system SHALL include the compiled `fwbull-report` binary, its dedicated manual page (`fwbull-report.8`), and the systemd timer and service units (`fwbull-report@.service`, `fwbull-report-*.timer`) in Debian (`.deb`) and Red Hat (`.rpm`) package distributions.

#### Scenario: Instalação do utilitário de relatórios via pacote .deb
- **WHEN** o administrador instala o pacote `.deb` do `fwbull`
- **THEN** o executável `/usr/sbin/fwbull-report` é instalado com permissões de execução (0755), a manpage é copiada para `/usr/share/man/man8/fwbull-report.8` e as unidades de timer são disponibilizadas em `/lib/systemd/system/`.

#### Scenario: Instalação do utilitário de relatórios via pacote .rpm
- **WHEN** o administrador instala o pacote `.rpm` do `fwbull`
- **THEN** o executável `/usr/sbin/fwbull-report` e as unidades systemd associadas são instaladas respeitando os padrões de empacotamento da distribuição.

