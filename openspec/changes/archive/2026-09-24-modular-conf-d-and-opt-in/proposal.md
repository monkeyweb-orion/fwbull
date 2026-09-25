# Proposal: Modular conf.d Configuration & Strict Opt-In Subsystem Model

## Why

Atualmente, o `fwbull` depende exclusivamente de um único arquivo monolítico de configuração (`fwbull.toml`). Isso dificulta a modularização e a automação de infraestrutura como código (Ansible, Puppet, Kubernetes ConfigMaps e pacotes de software de terceiros), onde cada serviço precisa declarar suas portas, watchers ou regras de firewall de forma isolada. Além disso, subsistemas como LFD, detecção de Portscan e regras de encaminhamento de Containers hoje nascem ativados por padrão (`default_true`), violando o princípio do menor privilégio e surpreendendo operadores que esperavam que recursos não explicitamente declarados permanecessem desativados.

Esta mudança introduz o suporte à pasta `conf.d/` para fragmentos de configuração modulares com mesclagem concatenada de listas, e consolida o modelo de segurança estrito onde qualquer recurso omitido ou não explicitamente habilitado com `enabled = true` é tratado como desativado.

## What Changes

- **Suporte ao diretório `conf.d/`**:
  - Carregamento automático de arquivos `.toml` contidos no diretório `conf.d/` adjacente ao arquivo de configuração principal ou em `/etc/fwbull/conf.d/`.
  - Processamento ordenado lexicograficamente (alfabético, ex: `00-general.toml`, `10-ports.toml`, `20-lfd.toml`).
  - Suporte à flag de linha de comando `--conf-dir <PATH>` na CLI do `fwbull`.
  - O arquivo base `fwbull.toml` torna-se opcional caso a pasta `conf.d/` exista e contenha arquivos de configuração válidos.
- **Semântica de Mesclagem (*Deep Merge*)**:
  - Tabelas TOML são mescladas recursivamente.
  - Escalares (strings, inteiros, booleanos) do arquivo posterior sobrescrevem os anteriores.
  - Vetores/Arrays (`tcp_in`, `tcp_out`, `allow_ips`, `deny_ips`, `ignore_ips`, `[[lfd.watchers]]`, `[[threat_intel.feeds]]`, etc.) são **concatenados**, com deduplicação automática para tipos primitivos (portas e IPs).
- **Opt-In Estrito de Recursos (**BREAKING**)**:
  - `lfd.enabled`, `portscan.enabled` e `containers.enabled` passam a ser `false` por padrão.
  - Todos os subsistemas do firewall agora nascem desativados por padrão.
  - Para ativar qualquer módulo ou serviço, a configuração deve conter explicitamente a declaração `enabled = true` (ex: `[lfd] enabled = true`).
  - Se um recurso não for declarado nas configurações, o firewall entenderá como desativado.

## Capabilities

### New Capabilities
- `config/modular`: Carregamento do diretório modular `conf.d/`, ordenação lexicográfica de arquivos `.toml`, algoritmo de mesclagem profunda (*deep merge*) com concatenação de vetores e modelo de ativação estrita (*strict opt-in*).

### Modified Capabilities
- `cli/commands`: Adição do argumento de linha de comando `--conf-dir` e suporte à resolução de configuração a partir de `conf.d/` sem exigir `fwbull.toml`.

## Impact

- **Código Afetado**:
  - `src/config/mod.rs`: Implementação de `FwConfig::load_with_conf_d()`, função de merge de `toml::Value`, e alteração dos defaults de `lfd.enabled`, `portscan.enabled` e `containers.enabled` para `false`.
  - `src/main.rs`: Atualização do fluxo de resolução de configuração para considerar `--conf-dir` e diretórios `conf.d/`.
  - `src/cli/mod.rs`: Adição do argumento opcional `--conf-dir` na estrutura `Cli`.
  - `src/bin/fwbulltop.rs` e `src/bin/fwbull-api.rs`: Adoção do novo loader modular de configuração.
  - Testes unitários e de integração em `src/config/mod.rs` e `tests/`.
- **Breaking Changes**:
  - Configurações que omitiam `[lfd]`, `[portscan]` ou `[containers]` esperando que eles rodassem ativados silenciosamente por padrão precisarão conter explicitamente `[lfd] enabled = true`, `[portscan] enabled = true` ou `[containers] enabled = true`.
