## Purpose

Provê o ciclo de vida e a orquestração do firewall no subsistema nftables do Linux, garantindo criação e remoção segura de tabelas e chains isoladas.

## ADDED Requirements

### Requirement: Tabela isolada no subsistema nftables
O sistema DEVE criar e gerenciar uma tabela dedicada com família `inet` chamada `fwbull`, sem alterar ou remover tabelas criadas por outros serviços ou ferramentas do sistema operacional.

#### Scenario: Inicialização da tabela fwbull
- **WHEN** o comando de início do firewall for executado
- **THEN** o sistema cria atômica e idempotentemente a tabela `inet fwbull` com chains base de input, output e forward.

#### Scenario: Parada do firewall
- **WHEN** o comando de parada do firewall for executado
- **THEN** o sistema descarrega a tabela `inet fwbull`, restaurando o fluxo de rede sem interferir em outras tabelas do sistema.

### Requirement: Regras padrão de segurança e estado
O sistema DEVE configurar as chains de entrada e saída com políticas de estado de conexão (`conntrack`), aceitando conexões estabelecidas e relacionadas, loopback e descartando pacotes inválidos.

#### Scenario: Pacotes com estado estabelecido
- **WHEN** um pacote pertence a uma conexão já aceita e existente
- **THEN** o firewall aceita imediatamente o pacote sem reavaliar a lista de portas.

#### Scenario: Pacotes com estado inválido
- **WHEN** um pacote com flags ou sequência de estado inválida chega à interface de rede
- **THEN** o firewall descarta o pacote silenciosamente.
