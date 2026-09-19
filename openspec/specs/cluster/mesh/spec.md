## Purpose

Permite a sincronização distribuída e em tempo real de eventos de banimento de IP e políticas de segurança entre múltiplos nós fwbull em uma malha de rede confiável.

## Requirements

### Requirement: Sincronização segura de bans via Cluster Mesh
The system SHALL support configuring a firewall cluster (`[cluster]`), transmitting UDP synchronization packets cryptographically signed with HMAC-SHA256 using a shared secret (`cluster_secret`), and MUST perform signature verification in constant-time to prevent side-channel timing attacks.

#### Scenario: Propagação de banimento para nós do cluster
- **WHEN** um nó local aplica um banimento temporário ou permanente em um IP de origem
- **THEN** o nó codifica o evento em um payload seguro e o transmite para todos os peers configurados na lista `peers`.

#### Scenario: Recepção e aplicação de banimento originado de peer
- **WHEN** um nó receptor recebe um pacote de sincronização válido com assinatura HMAC verificada em tempo constante e timestamp dentro da janela de tolerância anti-replay
- **THEN** o nó receptor insere o IP correspondente em seu set do nftables local e emite o evento no barramento local.

#### Scenario: Rejeição de pacote com assinatura adulterada
- **WHEN** um pacote com assinatura HMAC inválida ou divergente é recebido
- **THEN** a verificação falha em tempo constante e o pacote é descartado sem processamento.

### Requirement: Deduplicação e prevenção de loop de mensagens
O cluster mesh DEVE incluir um identificador único de nó (`node_id`) e um UUID/sequencial de mensagem em cada pacote para evitar loops de retransmissão infinita e processamento duplicado de eventos.

#### Scenario: Descarte de evento de ban já processado ou originado pelo próprio nó
- **WHEN** um nó recebe um pacote de sincronização com seu próprio `node_id` ou cujo ID de mensagem já foi processado nos últimos minutos
- **THEN** o nó descarta o pacote silenciosamente sem reaplicar as regras nem reenviar o pacote.
