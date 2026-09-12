## Purpose

Fornece um servidor HTTP embutido para responder requisições de clientes temporariamente bloqueados, exibindo uma página de aviso personalizada e amigável sobre o status do bloqueio.

## ADDED Requirements

### Requirement: Servidor HTTP embutido para notificação de bloqueio
O firewall DEVE fornecer um serviço HTTP assíncrono embutido (`[messenger]`) capaz de responder requisições HTTP na porta local configurada com um documento HTML informativo contendo o IP do cliente, status do ban, motivo e instruções de contato.

#### Scenario: Atendimento de requisição de cliente bloqueado
- **WHEN** uma requisição HTTP chega à porta do serviço Messenger
- **THEN** o serviço responde com código HTTP 200/403 e página HTML estilizada contendo os detalhes do bloqueio do cliente.

### Requirement: Personalização do conteúdo e contatos do Messenger
O serviço DEVE permitir a personalização do título da página, texto explicativo e endereço de e-mail de suporte técnico através do arquivo de configuração `fwbull.toml`.

#### Scenario: Renderização com dados customizados
- **WHEN** a configuração define `support_email = "noc@empresa.com"` e `custom_message = "Acesso temporariamente restrito"`
- **THEN** a página HTML servida inclui o e-mail de suporte e a mensagem configurada.
