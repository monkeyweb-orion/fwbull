## Why

Ambientes corporativos modernos distribuídos e clusters de servidores (web farms, nós de borda, proxies) necessitam de defesa coletiva em tempo real: um atacante bloqueado por força bruta em um nó de firewall deve ter sua suspensão propagada instantaneamente para todos os nós participantes do cluster. Além disso, portas de gerenciamento sensíveis (SSH, painéis de controle, VPNs) não devem ficar expostas na internet para scanners automatizados de vulnerabilidades, exigindo autenticação preliminar por sequência secreta de pacotes (Port Knocking) para abertura dinâmica do acesso.

## What Changes

- Adiciona configuração e suporte ao **Cluster Mesh & State Sync (`[cluster]`)**:
  - Comunicação assíncrona entre nós do cluster via UDP com autenticação criptográfica HMAC-SHA256 / AES-GCM baseada em chave pré-compartilhada (`cluster_secret`).
  - Sincronização bidirecional em tempo real de bans temporários e permanentes entre os nós da malha.
  - Mecanismo anti-replay e deduplicação de mensagens distribuídas com timestamp e identificador único de nó (`node_id`).
- Adiciona suporte a **Port Knocking Dinâmico (`[portknocking]`)**:
  - Definição declarativa de regras de knocking protegendo portas específicas (ex: SSH 22).
  - Monitoramento de sequências de portas TCP/UDP com janela de tolerância de tempo configurável (`window_secs`).
  - Liberação temporária automática do IP de origem no set `allow_ipv4` do nftables pelo tempo configurado (`open_secs`).
- Conecta o Cluster Mesh e o Port Knocking ao barramento central de eventos (`EventBus`).
- Adiciona visualização do status do cluster e das portas protegidas por knocking no comando `fwbull status`.

## Capabilities

### New Capabilities
- `cluster/mesh`: Sincronização distribuída de bans e eventos de segurança entre múltiplos nós fwbull em tempo real com mensagens assinadas.
- `auth/portknocking`: Abertura dinâmica e temporária de portas sensíveis mediante sequência secreta de conexões de pacotes (Port Knocking).

### Modified Capabilities
- `firewall/ruleset`: Suporte à geração de regras para captura de pacotes de knocking e sets temporários de liberação dinâmica.

## Impact

- **Código afetado**: `src/config/mod.rs`, `src/cluster/` (novo), `src/auth/portknocking.rs` (novo), `src/firewall/ruleset.rs`, `src/events/mod.rs`, `src/main.rs`.
- **Dependências**: Utilização do ecossistema Tokio (UdpSocket) e primitivas criptográficas padrão (`hmac`, `sha2`, `aes-gcm`).
- **Compatibilidade**: Totalmente retrocompatível com as Fases 1, 2 e 3 sem quebras de configuração existentes.
