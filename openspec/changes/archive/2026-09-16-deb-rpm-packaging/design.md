## Context

Consulte `proposal.md` para a motivação e `specs/packaging/deb-rpm/spec.md` para os requisitos.
O fwbull gera 3 binários principais (`fwbull`, `fwbulltop`, `fwbull-api`) e depende de `nftables` e `systemd` em tempo de execução. O ecossistema Rust provê ferramentas standalone (`cargo-deb` e `cargo-generate-rpm`) que empacotam diretamente os artefatos de build sem exigir ferramentas complexas de compilação em container/chroot no host de desenvolvimento, enquanto o arquivo `.spec` permite construção em infraestruturas tradicionais com `rpmbuild`.

## Goals / Non-Goals

**Goals:**
- Estruturar os metadados do `Cargo.toml` (`[package.metadata.deb]` e `[package.metadata.generate-rpm]`) para incluir de forma exaustiva binários, manpages, serviços systemd e autocompleções.
- Garantir paridade e completude no arquivo `packaging/rpm/fwbull.spec`.
- Refinar os scripts de ciclo de vida Debian (`postinst`, `prerm`, `postrm`) e macros RPM (`%post`, `%preun`, `%postun`).
- Prover um script de automação (`packaging/build_packages.sh`) que gera autocompleções e constrói ambos os pacotes de forma reprodutível.

**Non-Goals:**
- Configuração de repositório APT/YUM remoto ou assinatura com chaves GPG privadas neste momento.
- Suporte a empacotamentos legados SysVinit / OpenRC / Upstart (apenas systemd).

## Decisions

### 1. Uso de `cargo-deb` e `cargo-generate-rpm` como ferramentas primárias
- **Decisão**: Utilizar os metadados do `Cargo.toml` como fonte primária para `cargo deb` e `cargo generate-rpm`.
- **Alternativas consideradas**:
  - `fpm`: Exigiria dependência de Ruby e scripts externos.
  - `dpkg-buildpackage` puro: Exigiria árvore completa de arquivos `debian/` com regras complexas de build.
- **Racional**: `cargo-deb` e `cargo-generate-rpm` integram diretamente com o pipeline do Cargo e geram pacotes válidos e padronizados de forma leve e rápida.

### 2. Tratamento de Arquivos de Configuração
- **Decisão**: Marcar `/etc/fwbull/fwbull.toml` como arquivo de configuração preservado (`conffile` no Debian e `%config(noreplace)` no RPM).
- **Racional**: Evita que atualizações de versão do firewall sobrescrevam listas brancas, portas personalizadas e parâmetros de segurança definidos pelo administrador.

### 3. Integração com Systemd nos Ciclos de Vida
- **Decisão**:
  - Na instalação: Criar `/etc/fwbull` e recarregar os daemons do systemd (`systemctl daemon-reload`).
  - Na remoção/upgrade: Desativar/parar os serviços antes da exclusão dos binários e reiniciar o serviço se estiver ativo durante o upgrade (`%systemd_postun_with_restart`).

## Risks / Trade-offs

- **[Risco]** Ferramentas `cargo-deb` ou `cargo-generate-rpm` ausentes no ambiente do desenvolvedor.
  → *Mitigação*: O script `build_packages.sh` verifica a presença dos comandos e exibe instruções claras de instalação (`cargo install cargo-deb`, `cargo install cargo-generate-rpm`) sem quebrar a compilação padrão dos binários.
- **[Risco]** Sobrescrita de configurações em upgrades.
  → *Mitigação*: Configuração de flags de `conffiles` no debian e `config(noreplace)` no RPM spec.
