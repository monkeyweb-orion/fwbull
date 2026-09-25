## 1. Subsystem Opt-in Defaults

- [x] 1.1 Alterar defaults de `lfd.enabled`, `portscan.enabled` e `containers.enabled` de `default_true` para `default_false` em `src/config/mod.rs`
- [x] 1.2 Atualizar as implementações de `Default` para `LfdConfig`, `PortscanConfig` e `ContainerConfig` para inicializarem com `enabled = false`
- [x] 1.3 Atualizar testes unitários em `src/config/mod.rs` e `src/firewall/ruleset.rs` para acomodar os novos defaults de opt-in estrito

## 2. TOML Deep Merge Engine

- [x] 2.1 Implementar função de mesclagem recursiva `merge_toml_values(base: &mut toml::Value, overlay: toml::Value)` em `src/config/mod.rs`
- [x] 2.2 Implementar concatenação de arrays com lógica de deduplicação semântica para listas de portas e IPs primitivos
- [x] 2.3 Adicionar testes unitários cobrindo fusão de tabelas, sobrescrita de escalares e concatenação de vetores e watchers

## 3. Modular conf.d Loader & Discovery

- [x] 3.1 Implementar método `FwConfig::load(config_path: Option<&Path>, conf_dir: Option<&Path>)` com filtragem e ordenação lexicográfica de `*.toml`
- [x] 3.2 Suportar execução puramente modular quando `fwbull.toml` não existir mas `conf.d/*.toml` estiver presente
- [x] 3.3 Adicionar testes unitários com diretórios temporários simulando múltiplos fragmentos em `conf.d/` e arquivos ignorados (`.gitkeep`, `.bak`)

## 4. CLI & Status Integration

- [x] 4.1 Adicionar a opção `--conf-dir <PATH>` (com atalho `-d`) na estrutura `Cli` em `src/cli/mod.rs`
- [x] 4.2 Integrar a nova rotina de carregamento em `src/main.rs`, `src/bin/fwbulltop.rs` e `src/bin/fwbull-api.rs`
- [x] 4.3 Atualizar o comando `fwbull status` e logs de inicialização para exibir caminhos e contagem de fragmentos carregados de `conf.d/`

## 5. Verification & Validation

- [x] 5.1 Executar a suíte de testes `cargo test` validando que todos os módulos e integrações compilam e passam
- [x] 5.2 Validar cenário ponta a ponta com arquivos modulares de teste simulando injeção de portas adicionais via `conf.d/`

## 6. Packaging & Installation

- [x] 6.1 Atualizar `scripts/install.sh` para criar `/etc/fwbull/conf.d` com permissões `0700`
- [x] 6.2 Atualizar `packaging/debian/postinst` para configurar `/etc/fwbull/conf.d` na instalação do `.deb`
- [x] 6.3 Atualizar `packaging/rpm/fwbull.spec` com diretório `/etc/fwbull/conf.d` em `%install` e `%files`
- [x] 6.4 Atualizar `packaging/arch/PKGBUILD` para provisionar `/etc/fwbull/conf.d` no pacote Arch Linux
- [x] 6.5 Atualizar páginas de manual (`man/fwbull.8`, `man/fwbull.toml.5`) e documentação oficial (`docs/`)

