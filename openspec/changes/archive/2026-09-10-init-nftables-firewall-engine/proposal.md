## Why

Servidores Linux expostos na internet necessitam de proteção ativa contra acessos não autorizados, varredura de portas e tráfego abusivo. Tradicionalmente, ferramentas como o CSF (ConfigServer Security & Firewall) desempenharam esse papel com maestria, porém foram arquitetadas em torno de Perl e do legado `iptables`.

Esta proposta introduz a base do **fwbull**: um firewall moderno para hosts Linux, desenvolvido em **Rust**, utilizando nativamente o backend **`nftables`** (com Sets atômicos de alta performance para listas de bloqueio/permissão) e configuração declarativa moderna em formato **TOML**.

## What Changes

- **Inicialização do Projeto Rust**: Estrutura modular da aplicação com runtime assíncrono (`tokio`), CLI com subcomandos (`clap`) e tipagem rigorosa.
- **Motor de Configuração Moderna (TOML)**: Definição de políticas de firewall (portas TCP/UDP de entrada/saída, interfaces protegidas, modo de teste, listas de IPs).
- **Backend `nftables` Nativo**:
  - Criação da tabela dedicada `inet fwbull`.
  - Chains de filtragem de entrada (`input`), saída (`output`) e encaminhamento (`forward`).
  - Sets nomeados em kernel para lookup $O(1)$: `allow_ipv4`, `deny_ipv4`, `temp_deny_ipv4`, `allow_ipv6`, `deny_ipv6`.
  - Regras de tráfego básico: loopback (`lo`), pacotes com estado (`ct state established,related accept`), descarte de pacotes inválidos (`ct state invalid drop`).
  - Filtragem por portas declaradas em `TCP_IN`, `TCP_OUT`, `UDP_IN`, `UDP_OUT`.
- **Interface CLI**:
  - Inicialização e recarregamento de regras (`fwbull start`, `fwbull restart`, `fwbull stop`).
  - Gerenciamento rápido de IPs (`fwbull --deny <IP> [motivo]`, `fwbull --allow <IP> [motivo]`, `fwbull --temp-deny <IP> <segundos>`).
  - Verificação de status e listagem de regras ativas (`fwbull status`, `fwbull list`).

## Capabilities

### New Capabilities
- `firewall/engine`: Inicialização e orquestração do ciclo de vida das regras e tabelas `nftables`.
- `firewall/ruleset`: Compilação e aplicação atômica de regras a partir da configuração declarativa TOML.
- `firewall/ip-sets`: Gerenciamento dinâmico de conjuntos de IPs (allowlist, denylist permanente e temporária) em memória e sincronização com o kernel `nftables`.
- `cli/commands`: Interface de linha de comando para operadores gerenciarem o firewall, recarregarem configurações e consultarem status.

### Modified Capabilities
<!-- Nenhuma capacidade modificada (novo projeto) -->

## Impact

- **Código & Ferramental**: Criação do crate Rust `fwbull`, dependências (`tokio`, `clap`, `serde`, `toml`, `tracing`, `ipnet`).
- **Sistema Host**: Requer Linux com suporte a `nftables` e permissões de `CAP_NET_ADMIN` / `root` para aplicar regras de rede.
- **Segurança**: Fornece controle de acesso baseado em portas e listas de reputação IP sem interferir com outras tabelas `nftables` de outros serviços.
