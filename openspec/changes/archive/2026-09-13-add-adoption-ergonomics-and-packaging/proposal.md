## Why

Para que o **fwbull** se consolide como o substituto de fato do CSF (ConfigServer Security & Firewall) e do Fail2ban em servidores de produção, é essencial entregar uma experiência de operação e instalação de padrão industrial:
1. **Autocompletion no Shell**: Administradores precisam de agilidade e precisão no terminal com autocompletion de subcomandos e opções (`bash`, `zsh`, `fish`).
2. **Documentação Nativa do Sistema (Manpages)**: Suporte aos manuais padrão Unix `fwbull(8)` e `fwbull.toml(5)`.
3. **Migração Descomplicada do CSF (`import-csf`)**: Existência de milhares de servidores rodando CSF (`/etc/csf/csf.conf`, `csf.deny`, `csf.allow`). Uma rotina automatizada que converta essas configurações para `fwbull.toml` elimina o atrito de adoção.
4. **Empacotamento Nativo (`.deb`, `.rpm`, AUR)**: Permitir instalação limpa, versionada e gerenciada pelos gerenciadores de pacotes de distribuições Debian/Ubuntu, RHEL/AlmaLinux/Rocky e Arch Linux.

## What Changes

- **Subcomando `fwbull completions <shell>`**:
  - Geração dinâmica de scripts de completion para `bash`, `zsh`, `fish`, `powershell` e `elvish` através de `clap_complete`.
- **Subcomando `fwbull import-csf <path/to/csf.conf>`**:
  - Parser de arquivos de configuração CSF (`csf.conf`, `csf.deny`, `csf.allow`, `csf.ignore`).
  - Mapeamento de portas TCP/UDP (`TCP_IN`, `TCP_OUT`, `UDP_IN`, `UDP_OUT`), configurações de LFD (`LF_TRIGGER`, `LF_TRIGGER_PERM`, `LF_SSHD`, etc.), listas de IPs permitidos/negados e geração de `fwbull.toml` equivalente com relatório de migração.
- **Geração de Manpages**:
  - Scripts/build de documentação troff padrão Unix para `fwbull.8` (CLI) e `fwbull.toml.5` (Configuração).
- **Scripts e Configurações de Empacotamento**:
  - Definição de packaging para `.deb` (`cargo-deb`), `.rpm` (`cargo-generate-rpm`) e `PKGBUILD` para o Arch User Repository (AUR).
  - Atualização do script de instalação `scripts/install.sh` para integrar completions e manpages automaticamente.

## Capabilities

### New Capabilities
- `cli/completions`: Geração de scripts de autocompletion para múltiplos shells Unix.
- `cli/import-csf`: Ferramenta CLI de análise, conversão e migração de regras do CSF para o formato nativo do fwbull.
- `distribution/packaging`: Metadados e scripts de construção para pacotes binários Linux (.deb, .rpm, AUR).

### Modified Capabilities
- `cli/commands`: Adição dos novos subcomandos `completions` e `import-csf` à interface de linha de comando.

## Impact

- Adição da dependência `clap_complete` no `Cargo.toml`.
- Criação dos módulos `src/cli/completions.rs` e `src/cli/csf_importer.rs`.
- Atualização do `src/cli/mod.rs` e `src/main.rs` para rotear os novos comandos.
- Adição dos diretórios `man/` e `packaging/` com especificações para `.deb`, `.rpm` e `PKGBUILD`.
- Zero quebra de compatibilidade com as regras atuais do `fwbull.toml`.
