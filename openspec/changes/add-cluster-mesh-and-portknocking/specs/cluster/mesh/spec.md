## Purpose

Permite a sincronização distribuída e em tempo real de eventos de banimento de IP e políticas de segurança entre múltiplos nós fwbull em uma malha de rede confiável.

## ADDED Requirements

### Requirement: Sincronização segura de bans via Cluster Mesh
O sistema DEVE permitir a configuração de um cluster de firewalls (`[cluster]`), transmitindo pacotes de sincronização UDP assinados criptograficamente com HMAC-SHA256 utilizando uma chave secreta compartilhada (`cluster_secret`).

#### Scenario: Propagação de banimento para nós do cluster
- **WHEN** um nó local aplica um banimento temporário ou permanente em um IP de origem
- **THEN** o nó codifica o evento em um payload seguro e o transmite para todos os peers configurados na lista `peers`.

#### Scenario: Recepção e aplicação de banimento originado de peer
- **WHEN** um nó receptor recebe um pacote de sincronização válido com assinatura HMAC correta e timestamp dentro da janela de tolerância anti-replay
- **THEN** o nó receptor insere o IP correspondente em seu set do nftables local e emite o evento no barramento local.

### Requirement: Deduplicação e prevenção de loop de mensagens
O cluster mesh DEVE incluir um identificador único de nó (`node_id`) e um UUID/sequencial de mensagem em cada pacote para evitar loops de retransmissão infinita e processamento duplicado de eventos.

#### Scenario: Descarte de evento de ban já processado ou originado pelo próprio nó
- **WHEN** um nó recebe um pacote de sincronização com seu próprio `node_id` ou cujo ID de mensagem já foi processado nos últimos minutos
- **THEN** o nó descarta o pacote silenciosamente sem reaplicar as regras nem reenviar o pacote.
