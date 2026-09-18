## 1. Debian Packaging Setup & Lifecycle Scripts

- [x] 1.1 Atualizar metadados `[package.metadata.deb]` no `Cargo.toml` com inclusão das autocompleções e assets completos.
- [x] 1.2 Refinar scripts Debian em `packaging/debian/` (`postinst`, `prerm`, `postrm`) com controle de serviços systemd e daemon-reload.

## 2. RPM Packaging Setup & Specfile Parity

- [x] 2.1 Atualizar `[package.metadata.generate-rpm]` no `Cargo.toml` com assets e marcação de arquivos de configuração.
- [x] 2.2 Atualizar `packaging/rpm/fwbull.spec` garantindo inclusão de `fwbulltop`, `fwbull-api`, serviços systemd adicionais e completions.

## 3. Script de Automação & Documentação

- [x] 3.1 Aprimorar `packaging/build_packages.sh` com suporte a geração de completions, verificação de ferramentas e mensagens claras.
- [x] 3.2 Documentar o processo de instalação via pacotes `.deb` e `.rpm` no `README.md` e na documentação oficial.

## 4. Validação & Verificação

- [x] 4.1 Executar `openspec validate deb-rpm-packaging --strict` para validação de conformidade dos artefatos.
- [x] 4.2 Validar a geração dos pacotes com as ferramentas disponíveis.
