## Context

O **fwbull** conta com um motor completo de segurança de rede e detecção de intrusão (`nftables`, LFD, scanner `/proc`, cluster mesh, detecção de portscan e port knocking). No entanto, para ser adotado amplamente em substituição ao CSF e Fail2ban, faltam componentes essenciais de ergonomia de linha de comando, migração assistida de configurações legadas e empacotamento para distribuições Linux populares.

Este documento de design detalha a arquitetura do gerador de autocompletions multi-shell, o motor de tradução e importação do CSF (`import-csf`), a infraestrutura de manpages Unix e a esteira de empacotamento binário (`.deb`, `.rpm`, AUR).

## Goals / Non-Goals

**Goals:**
- Prover autocompletion nativo e dinâmico para `bash`, `zsh`, `fish`, `powershell` e `elvish` integrado ao comando `fwbull completions <shell>`.
- Permitir importação fiel de portas, regras de LFD, listas de bloqueio (`csf.deny`) e listas de permissão (`csf.allow`) com comando `fwbull import-csf <csf.conf>`.
- Disponibilizar manpages no padrão Unix troff (`man 8 fwbull` e `man 5 fwbull.toml`).
- Estruturar metadados e scripts de build para empacotamento nativo em Debian/Ubuntu (`.deb`), RHEL/AlmaLinux/Rocky (`.rpm`) e Arch Linux (`PKGBUILD`).
- Atualizar o instalador `scripts/install.sh` para instalar automaticamente completions e manpages.

**Non-Goals:**
- Emular 100% de scripts Perl legados do CSF que não façam sentido no paradigma do fwbull (ex: verificações de cPanel UI internas). Opções não suportadas serão ignoradas com avisos claros.
- Criar repositório APT/YUM remoto próprio nesta fase (o foco é a geração automatizada e local dos pacotes de distribuição).

## Decisions

### 1. Geração de Shell Completions via `clap_complete`
- **Decisão**: Integrar a crate `clap_complete` vinculada ao struct `Cli` do `clap`.
- **Implementação**:
  - Subcomando `fwbull completions <shell>` que chama `clap_complete::generate` e escreve diretamente no `io::stdout()`.
  - Shells suportados: `Bash`, `Zsh`, `Fish`, `PowerShell`, `Elvish`.
- **Racional**: Garante que qualquer novo comando, argumento ou flag adicionado à CLI do `fwbull` seja refletido instantaneamente nos scripts de autocompletion sem manutenção manual de scripts de shell.

### 2. Motor de Tradução e Migração CSF (`csf_importer.rs`)
- **Decisão**: Criar um parser estruturado linha a linha com tolerância a comentários (`#`), espaços e diretivas legadas do CSF:
  - **Mapeamento de Portas**:
    - `TCP_IN`, `TCP_OUT`, `UDP_IN`, `UDP_OUT` -> parseadas de strings separadas por vírgula (`"22,80,443,30000:35000"`) para `Vec<u16>` e ranges.
    - `ICMP_IN`, `ICMP_OUT` -> booleanos em `[ports]`.
  - **Mapeamento de LFD**:
    - `LF_TRIGGER` -> `max_failures`.
    - `LF_TRIGGER_PERM` -> `perm_failure_threshold` (e habilita `perm_block_enabled`).
    - `CT_LIMIT` -> `connlimit_per_ip`.
    - `SYNFLOOD` -> `syn_flood_enabled`.
    - `LF_INTERVAL` -> `failure_window_secs`.
  - **Mapeamento de Listas de IP**:
    - Localiza arquivos adjacentes `csf.deny`, `csf.allow`, `csf.ignore` (ou caminhos fornecidos).
    - Extrai IPs/CIDRs e comentários de justificativa (ex: `# lfd: Failed SSH login`).
    - Adiciona à persistência do `fwbull` (`/etc/fwbull/deny.ips`, `allow.ips`).
  - **Modo Dry-Run e Relatório**:
    - Opção `--dry-run` para exibir o TOML resultante e a tabela comparativa no stdout sem alterar o disco.
    - Opção `--output <path>` para definir o arquivo de destino (default `/etc/fwbull/fwbull.toml`).

### 3. Manpages Padronizadas Unix (`man/`)
- **Decisão**: Fornecer arquivos troff versionados no repositório:
  - `man/fwbull.8`: Referência completa de todos os subcomandos, opções e exemplos de uso do executável.
  - `man/fwbull.toml.5`: Referência da sintaxe, seções e campos do arquivo de configuração.
- **Racional**: Assegura que o comando `man fwbull` funcione em qualquer servidor sem conexão à internet.

### 4. Empacotamento de Distribuições (`packaging/`)
- **Decisão**:
  - `packaging/debian/` (ou configuração no `Cargo.toml` via `cargo-deb`): Definição de metadados, dependências (`nftables`, `systemd`), arquivos de configuração e scripts `postinst`/`prerm` para Debian/Ubuntu.
  - `packaging/rpm/` (ou `cargo-generate-rpm`): Definição de spec RPM para RHEL, CentOS, AlmaLinux, Rocky Linux e Fedora.
  - `packaging/arch/PKGBUILD`: Script de build e empacotamento para Arch Linux / AUR.
  - Script helper `packaging/build_packages.sh` para orquestrar a geração dos artefatos.

## Risks / Trade-offs

- **[Risco] Sintaxe complexa de portas no CSF (ex: `port ranges` com pipes ou múltiplos dois pontos `30000:35000|tcp`)**:
  - *Mitigação*: Implementar parser flexível com regex/split para extrair ranges `min..max` e sanitizar protocolos.
- **[Risco] Arquivo de destino `fwbull.toml` existente sendo sobrescrito**:
  - *Mitigação*: Criar backup automático (`fwbull.toml.bak.<timestamp>`) antes de salvar o arquivo gerado pelo `import-csf`, a menos que forçado explicitamente.
- **[Risco] Diretórios de completion inexistentes em sistemas minimalistas**:
  - *Mitigação*: No `install.sh`, verificar se o diretório do shell existe antes de copiar o arquivo de completion; criar com `mkdir -p` quando apropriado.
