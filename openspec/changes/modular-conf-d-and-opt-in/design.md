# Technical Design: Modular conf.d Configuration & Strict Opt-In

## Context

Atualmente, o carregamento de configurações do `fwbull` é estático e centralizado na função `FwConfig::from_file`, que lê uma única string de arquivo e a deserializa via `toml::from_str`. Na estrutura `FwConfig`, a maioria dos módulos possui `#[serde(default)]` e seus tipos implementam `Default`. Contudo, `LfdConfig`, `PortscanConfig` e `ContainerConfig` utilizam `default_true` para o campo `enabled`, fazendo com que sejam ativados mesmo quando omitidos.

Para suportar configurações particionadas e garantir o modelo de menor privilégio, o carregador de configurações precisa atuar em duas fases:
1. Resolução e mesclagem de arquivos TOML intermediários (`toml::Value`).
2. Deserialização da árvore mesclada para o tipo fortemente tipado `FwConfig`.

## Goals / Non-Goals

**Goals:**
- Prover a função `FwConfig::load(config_path: Option<&Path>, conf_dir: Option<&Path>)` que descobre, ordena e mescla `fwbull.toml` e `conf.d/*.toml`.
- Implementar algoritmo de mesclagem profunda (*deep merge*) para `toml::Value`:
  - Tabelas: união recursiva de chaves.
  - Escalares: sobrescrita com precedência para o arquivo posterior na ordem lexicográfica.
  - Vetores: concatenação de elementos, com deduplicação de portas e IPs primitivos.
- Suportar execução puramente modular onde `fwbull.toml` é ausente mas `conf.d/` contém arquivos `.toml`.
- Converter `lfd.enabled`, `portscan.enabled` e `containers.enabled` para `default_false`, garantindo que qualquer módulo sem `enabled = true` seja desativado.
- Adicionar a opção CLI `--conf-dir <PATH>` e atualizar `fwbull status` para exibir os diretórios e arquivos carregados.

**Non-Goals:**
- Suportar outros formatos de serialização (como YAML ou JSON) para configuração do daemon.
- Recarga dinâmica via inotify em tempo de execução sem passar pelo comando de `reload`/`restart` ou sinal `SIGHUP`.

## Decisions

### 1. Mesclagem em nível de `toml::Value` antes da deserialização
- **Decisão**: Fazer o *deep merge* sobre árvores de `toml::Value` em vez de deserializar cada arquivo em instâncias parciais de `FwConfig`.
- **Justificativa**: Evita duplicar todas as estruturas de configuração com versões `Partial<T>` ou campos `Option<T>` opcionais adicionais. Permite que um arquivo em `conf.d/` declare apenas uma subseção (ex: apenas `[[lfd.watchers]]` ou apenas `[ports] tcp_in = [80]`), deixando que o parser TOML e as anotações do serde cuidem da validação final do objeto unificado.
- **Alternativas consideradas**:
  - *Structs parciais*: Criar `PartialFwConfig` onde todo campo é `Option<T>`. Rejeitado por gerar centenas de linhas de código boilerplate e alto custo de manutenção.

### 2. Concatenação de vetores com deduplicação semântica
- **Decisão**: Quando ambas as chaves contêm `toml::Value::Array`, os elementos do arquivo posterior são adicionados ao final da lista existente. Para arrays de portas e IPs (`tcp_in`, `tcp_out`, `udp_in`, `udp_out`, `allow_ips`, `deny_ips`, `ignore_ips`), após a deserialização ou durante o merge, valores duplicados são removidos mantendo a estabilidade. Para arrays de tabelas (`watchers`, `feeds`), todos os itens são preservados.
- **Justificativa**: Atende diretamente à necessidade de pacotes instalados (ex: Nginx, Asterisk, PostgreSQL) adicionarem suas próprias portas ou regras sem sobrescrever o que o administrador definiu no arquivo base.
- **Alternativas consideradas**:
  - *Sobrescrita total de arrays*: Foi descartada pois um arquivo em `conf.d/` que adicionasse `tcp_in = [80]` apagaria a porta SSH `22` declarada no arquivo principal.

### 3. Opt-in estrito via alteração de defaults
- **Decisão**: Alterar as funções auxiliares e anotações serde de `LfdConfig`, `PortscanConfig` e `ContainerConfig` de `default_true` para `default_false`.
- **Justificativa**: Cria um comportamento 100% homogêneo em todos os 21 subsistemas do `fwbull`. Se um administrador não declarar o recurso, ou declará-lo sem `enabled = true`, o subsistema não é carregado nem consome recursos do sistema.
- **Alternativas consideradas**:
  - *Inferência por presença de tabela*: Considerar o módulo ativado se a tabela `[lfd]` existir, mesmo sem `enabled = true`. Rejeitado para evitar ambiguidades e comportamentos inesperados quando múltiplos arquivos de `conf.d/` tocam em configurações secundárias de um módulo.

### 4. Ordem e precedência de carregamento
- **Ordem de aplicação**:
  1. `FwConfig::default()` (valores padrão do sistema, tudo desativado exceto proteções básicas de kernel e portas essenciais).
  2. `fwbull.toml` (se existir).
  3. `conf.d/*.toml` (em ordem lexicográfica, ex: `00-general.toml`, `10-ports.toml`, `99-overrides.toml`).
- **Resolução do diretório `conf.d`**:
  - Se `--conf-dir` foi passado na linha de comando, usa o caminho fornecido.
  - Senão, se `--config` foi passado, busca `conf.d/` relativo ao diretório pai desse arquivo.
  - Senão, se `./fwbull.toml` ou `./conf.d` existir no diretório atual, usa `./conf.d`.
  - Senão, busca `/etc/fwbull/conf.d`.

## Risks / Trade-offs

- **[Quebra de compatibilidade em configs mínimas]** → Operadores que criaram arquivos customizados omitindo `[lfd]` e esperando que ele ficasse ativo verão o LFD desligado.
  - *Mitigação*: O arquivo modelo `fwbull.toml` que acompanha a distribuição já possui explicitamente `[lfd] enabled = true` e `[portscan] enabled = true`. A mudança será destacada no changelog como breaking change da versão.
- **[Erro de sintaxe em um único arquivo de conf.d]** → Se um pacote ou script criar um arquivo `.toml` inválido em `conf.d/`, o firewall poderia falhar na inicialização.
  - *Mitigação*: O loader emitirá `ConfigError::Io` ou `ConfigError::Parse` especificando exatamente o nome do arquivo com defeito e a linha do erro, impedindo que o firewall suba com estado corrompido ou inseguro.

## Migration Plan

1. Usuários utilizando a instalação padrão com `/etc/fwbull/fwbull.toml` completo não sofrem impacto, pois os blocos já declaram `enabled = true`.
2. Usuários que utilizam automações (Ansible/Docker) podem migrar para fragmentos limpos em `/etc/fwbull/conf.d/` removendo a necessidade de manter templates complexos de arquivo único.
