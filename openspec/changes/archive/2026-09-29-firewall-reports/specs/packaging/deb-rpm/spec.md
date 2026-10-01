## ADDED Requirements

### Requirement: Inclusão do executável e timers de relatório nos pacotes nativos
The system SHALL include the compiled `fwbull-report` binary, its dedicated manual page (`fwbull-report.8`), and the systemd timer and service units (`fwbull-report@.service`, `fwbull-report-*.timer`) in Debian (`.deb`) and Red Hat (`.rpm`) package distributions.

#### Scenario: Instalação do utilitário de relatórios via pacote .deb
- **WHEN** o administrador instala o pacote `.deb` do `fwbull`
- **THEN** o executável `/usr/sbin/fwbull-report` é instalado com permissões de execução (0755), a manpage é copiada para `/usr/share/man/man8/fwbull-report.8` e as unidades de timer são disponibilizadas em `/lib/systemd/system/`.

#### Scenario: Instalação do utilitário de relatórios via pacote .rpm
- **WHEN** o administrador instala o pacote `.rpm` do `fwbull`
- **THEN** o executável `/usr/sbin/fwbull-report` e as unidades systemd associadas são instaladas respeitando os padrões de empacotamento da distribuição.
