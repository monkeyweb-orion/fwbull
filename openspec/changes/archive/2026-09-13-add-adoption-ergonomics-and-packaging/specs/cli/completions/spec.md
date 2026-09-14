## Purpose

Geração e integração de scripts de autocompletion de terminal para múltiplos shells Unix e shells modernos, acelerando o trabalho operacional e reduzindo erros de sintaxe na CLI do fwbull.

## Requirements

### Requirement: Suporte multi-shell
O motor de completions DEVE suportar os principais shells do ecossistema Linux/Unix: Bash, Zsh, Fish, PowerShell e Elvish.

#### Scenario: Integração no Zsh
- **WHEN** o usuário executa `fwbull completions zsh` e redireciona para a pasta de funções do zsh (`$fpath`)
- **THEN** o shell zsh autocompleta subcomandos (`start`, `stop`, `restart`, `status`, `list`, `audit`, `daemon`, `completions`, `import-csf`) e flags de ação rápida (`-d`, `-a`, `-t`, `-r`, `-s`).

### Requirement: Integração automática no instalador
O script de instalação do sistema (`scripts/install.sh`) DEVE gerar e instalar automaticamente os completions nos diretórios padrão do sistema operacional quando os shells respectivos estiverem presentes (`/usr/share/bash-completion/completions/fwbull`, `/usr/share/zsh/site-functions/_fwbull`, `/usr/share/fish/vendor_completions.d/fwbull.fish`).

#### Scenario: Instalação via install.sh
- **WHEN** o administrador executa `sudo bash scripts/install.sh`
- **THEN** os arquivos de autocompletion são gravados nos diretórios padrão do sistema para disponibilidade imediata a todos os usuários.
