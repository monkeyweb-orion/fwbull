## Why

Distribuições Linux corporativas e servidores de produção (Debian, Ubuntu, RHEL, CentOS, Rocky Linux, Fedora, openSUSE) requerem instalação, atualização e remoção limpas gerenciadas pelos gerenciadores de pacotes nativos (`apt`, `dpkg`, `dnf`, `yum`, `rpm`). Atualmente o fwbull possui arquivos de empacotamento preliminares, mas carece de especificação formal, paridade entre os binários (`fwbull`, `fwbulltop`, `fwbull-api`), empacotamento automatizado das shell completions, scripts de ciclo de vida do systemd e validação de instalação dos pacotes `.deb` e `.rpm`.

## What Changes

- Padronização e completude dos metadados de empacotamento `.deb` (`cargo-deb`) e `.rpm` (`cargo-generate-rpm` / `fwbull.spec`).
- Inclusão consistente de todos os 3 binários (`fwbull`, `fwbulltop`, `fwbull-api`), unidades systemd (`fwbull.service`, `fwbull-api.service`), manpages (`fwbull.8`, `fwbull.toml.5`) e shell completions (`bash`, `zsh`, `fish`) nos pacotes.
- Automação do pipeline de compilação e empacotamento em script unificado (`packaging/build_packages.sh`).
- Tratamento de ciclo de vida nos scripts de pré/pós-instalação e remoção (`postinst`, `prerm`, `postrm`, spec macros `%post`, `%preun`, `%postun`), garantindo `systemctl daemon-reload`, preservação de arquivos de configuração modificados (`/etc/fwbull/fwbull.toml`) e parada graciosa de daemons.

## Capabilities

### New Capabilities
- `packaging/deb-rpm`: Requisitos para geração, estrutura de arquivos, metadados, scripts de ciclo de vida e consistência dos pacotes nativos `.deb` e `.rpm` do fwbull.

### Modified Capabilities
*(Nenhuma especificação existente teve seus requisitos comportamentais alterados)*

## Impact

- **Build / Packaging**: Atualização do `Cargo.toml` (`[package.metadata.deb]`, `[package.metadata.generate-rpm]`), `packaging/rpm/fwbull.spec`, `packaging/debian/*`, e `packaging/build_packages.sh`.
- **Binários & Assets**: Garante que o processo de empacotamento incorpore os binários compilados, manpages, configurações padrão e autocompleções geradas.
- **Sistemas de Destino**: Suporte aprimorado para instalação nativa via `dpkg -i` / `apt install` e `rpm -i` / `dnf install`.
