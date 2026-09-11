## Context

Construção de uma solução de firewall host-based de alta performance em Rust chamada `fwbull`, inspirada no CSF, mas adotando `nftables` e configuração moderna em TOML.

## Goals / Non-Goals

**Goals:**
- **Uso Mínimo de Recursos**: Alvo de RSS < 15MB em execução contínua e consumo residual de CPU, viabilizando uso em VPS de baixo custo (512MB/1GB RAM).
- **Offloading para Kernel**: Transferir gerenciamento de sets e expirações de timeout diretamente para o kernel `nftables`.
- **Binário Otimizado e Enxuto**: Compilação com LTO, strip de símbolos e panic abort para binário final leve (< 5MB).
- Criação de uma tabela atômica `inet fwbull` no Linux nftables.
- Parsing e validação de configurações em TOML (`fwbull.toml`).
- Gerenciamento de listas de liberação e bloqueio via *Sets* do nftables.
- CLI ergonômica com `clap` para controle operacional e inspeção.
- Abstração clara do backend para permitir testes unitários sem necessidade de privilégios de root reais durante a compilação/testes.

**Non-Goals:**
- Implementação imediata do LFD (Login Failure Daemon / log tailer com regex) neste primeiro bloco de mudança — o LFD será implementado na mudança subsequente sobre a base deste motor.
- Interface Web ou API gRPC/REST (foco inicial é CLI + Daemon local leve).

## Decisions

### 1. Formato de Configuração: TOML moderno (`fwbull.toml`)
- **Decisão**: Usar `serde` e `toml` com estruturas de dados fortemente tipadas (`PortRange`, `IpNet`, `Duration`).
- **Alternativas consideradas**: Formato legatário `KEY = "VAL"` do CSF ou YAML. TOML oferece melhor legibilidade e forte tipagem no ecossistema Rust.

### 2. Comunicação com o `nftables`
- **Decisão**: Gerar manifestos/blocos transacionais e interagir via execução controlada de `nft -f` / subcomandos com validação estrita de integridade e tratamento de erros.
- **Rationale**: Permite atomicidade instantânea (`nft -f` substitui/aplica regras sem janelas de vulnerabilidade), simplifica depuração e evita dependências instáveis de bindings C/libnftables que quebram entre distribuições Linux.

### 3. Estrutura de Tabelas e Chains no `nftables`
- **Tabela**: `table inet fwbull`
- **Sets**:
  - `set allow_ipv4 { type ipv4_addr; flags interval; }`
  - `set deny_ipv4 { type ipv4_addr; flags interval; }`
  - `set temp_deny_ipv4 { type ipv4_addr; flags timeout, interval; }`
  - Equivalentes para IPv6 (`allow_ipv6`, `deny_ipv6`, `temp_deny_ipv6`).
- **Chains**:
  - `chain input { type filter hook input priority -10; policy drop; ... }`
  - `chain output { type filter hook output priority -10; policy accept; ... }`
  - `chain forward { type filter hook forward priority -10; policy drop; ... }`

### 4. Modelo de Arquitetura de Módulos Rust
- `src/config/`: Definições de configuração e validação.
- `src/firewall/`:
  - `ruleset.rs`: Construtor do script/manifesto nftables.
  - `backend.rs`: Trait de execução (`FirewallBackend`) para desacoplamento de chamadas de sistema.
  - `ipset.rs`: Operações pontuais em sets (`add element`, `delete element`).
- `src/cli/`: Definição de comandos CLI (`start`, `stop`, `restart`, `status`, `deny`, `allow`, `temp-deny`).

## Risks / Trade-offs

- **[Risco de Lockout SSH]** → **Mitigação**: Implementação de `testing_mode` (rollback automático em 5 minutos) e aviso em tempo de carregamento caso a porta SSH configurada não esteja na lista `tcp_in`.
- **[Permissões de Root]** → **Mitigação**: Validação explícita de `UID == 0` / `CAP_NET_ADMIN` ao executar comandos que afetam o kernel, com mensagens de erro amigáveis ao usuário.
