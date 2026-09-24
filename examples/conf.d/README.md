# Diretório de Configurações Modulares (`conf.d/`)

Este diretório exemplifica como estruturar configurações modulares (*drop-in*) no `fwbull`.

## Como Funciona

1. **Ordem de Carregamento**:
   - Os arquivos com extensão `.toml` são carregados e mesclados em **ordem alfabética/lexicográfica** (ex: `10-*.toml`, `20-*.toml`, `30-*.toml`).
   - Podem ser combinados com o arquivo base `/etc/fwbull/fwbull.toml` ou utilizados de forma autônoma.

2. **Regras de Mesclagem**:
   - **Tabelas e Seções**: São mescladas recursivamente (ex: `[ports]`, `[network]`, `[lists]`).
   - **Vetores/Arrays Primitivos**: Portas (`tcp_in`, `udp_in`, etc.) e IPs (`allow_ips`, `deny_ips`) são **concatenados e deduplicados automaticamente**.
   - **Vetores de Objetos**: Elementos com campo `name` (como feeds de `threat_intel` ou watchers de `process_watchdog`) têm o item existente atualizado ou um novo adicionado.
   - **Campos Escalares**: O último valor processado sobrescreve os anteriores.

3. **Como Utilizar**:
   - Copie os arquivos desejados para `/etc/fwbull/conf.d/` (ou configure `conf_dir = "/caminho/personalizado/conf.d"` na seção `[general]` do `/etc/fwbull/fwbull.toml`).
   - Ou passe o diretório via linha de comando: `fwbull apply --conf-dir ./conf.d`
