## Purpose

Parser e tradutor de regras de configuração legadas do ConfigServer Security & Firewall (CSF) para a estrutura nativa de configuração do fwbull (`fwbull.toml`), preservando portas, thresholds de LFD, listas de bloqueio/permissão e emitindo avisos detalhados sobre divergências.

## Requirements

### Requirement: Parsing e mapeamento de portas e rede
O importador DEVE extrair as variáveis `TCP_IN`, `TCP_OUT`, `UDP_IN`, `UDP_OUT`, `ICMP_IN`, `ICMP_OUT` do arquivo `csf.conf` e mapeá-las para arrays numéricos e booleanos da seção `[ports]` do `fwbull.toml`.

#### Scenario: Mapeamento de portas com ranges e listas
- **WHEN** o `csf.conf` define `TCP_IN = "20,21,22,80,443,30000:35000"`
- **THEN** o importador parseia as portas individuais e converte ranges para a sintaxe suportada pelo fwbull.

### Requirement: Mapeamento de parâmetros do LFD e DoS
O importador DEVE mapear as diretivas principais do LFD: `LF_TRIGGER` (max_failures), `LF_TRIGGER_PERM` (perm_failure_threshold), `CT_LIMIT` (connlimit_per_ip), `SYNFLOOD` (syn_flood_enabled) e caminhos de log correspondentes.

#### Scenario: Conversão de regras LFD
- **WHEN** o `csf.conf` possui `LF_TRIGGER = "5"`, `LF_TRIGGER_PERM = "3"` e `LF_SSHD = "5"`
- **THEN** o arquivo de configuração gerado define `max_failures = 5`, `perm_block_enabled = true` e `perm_failure_threshold = 3`.

### Requirement: Migração de listas de IP (`csf.deny`, `csf.allow`, `csf.ignore`)
Quando a flag `--include-lists` for informada (ou por padrão se os arquivos estiverem no mesmo diretório), o importador DEVE ler os arquivos `csf.deny`, `csf.allow` e `csf.ignore`, extrair IPs e comentários associados e transferi-los para as listas correspondentes do fwbull.

#### Scenario: Importação de csf.deny com comentários
- **WHEN** o arquivo `csf.deny` contém entradas no formato `198.51.100.1 # lfd: (sshd) Failed SSH login from 198.51.100.1`
- **THEN** os IPs válidos e seus respectivos comentários são migrados para a lista persistente de negação do fwbull.

### Requirement: Relatório de migração e avisos de compatibilidade
O importador DEVE emitir no terminal um sumário detalhado destacando as diretivas convertidas com sucesso, diretivas ignoradas (por não serem aplicáveis a nftables/Rust) e recomendações pós-migração.

#### Scenario: Emissão de relatório
- **WHEN** o comando `fwbull import-csf /etc/csf/csf.conf` é finalizado
- **THEN** o terminal exibe a contagem de portas importadas, parâmetros de segurança ajustados e o caminho do arquivo `fwbull.toml` gerado.
