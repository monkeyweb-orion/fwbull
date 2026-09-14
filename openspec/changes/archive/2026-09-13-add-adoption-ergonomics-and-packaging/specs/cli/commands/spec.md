## Purpose

Interface de linha de comando para operadores e daemons gerenciarem o ciclo de vida do firewall, modificarem regras, gerarem autocompletions e importarem configurações legadas.

## ADDED Requirements

### Requirement: Subcomando de geração de completions
O sistema DEVE fornecer o subcomando `fwbull completions <shell>` que emite o script de autocompletion para stdout compatível com o shell especificado (`bash`, `zsh`, `fish`, `powershell`, `elvish`).

#### Scenario: Geração de script para Bash
- **WHEN** o usuário executa `fwbull completions bash`
- **THEN** o sistema gera na saída padrão o script completo de autocompletion com suporte a todos os subcomandos, opções curtas e longas.

### Requirement: Subcomando de importação do CSF
O sistema DEVE fornecer o subcomando `fwbull import-csf <caminho_csf_conf>` com opções de visualização (`--dry-run`), arquivo de saída (`-o / --output`) e inclusão de listas de IP (`--include-lists`).

#### Scenario: Importação em modo dry-run
- **WHEN** o usuário executa `fwbull import-csf /etc/csf/csf.conf --dry-run`
- **THEN** o sistema analisa a configuração do CSF, exibe um relatório com portas mapeadas, parâmetros de LFD convertidos, avisos de opções não suportadas e o preview do `fwbull.toml` gerado sem sobrescrever arquivos.
