## ADDED Requirements

### Requirement: Proteção contra IP spoofing em cabeçalhos HTTP
The system SHALL NOT / O detector LFD NÃO DEVE utilizar cabeçalhos HTTP não autenticados (`X-Forwarded-For`, `X-Real-IP`) como regra de detecção padrão para extração de endereços IP de atacantes, prevenindo que atacantes remotos forjem cabeçalhos em requisições para induzir o banimento no firewall de endereços IP de vítimas inocentes.

#### Scenario: Linha de log com cabeçalho X-Forwarded-For arbitrário
- **WHEN** uma requisição web gera falha ou código 404 e contém cabeçalho `X-Forwarded-For` arbitrário nos logs
- **THEN** o detector descarta ou ignora o cabeçalho não autenticado para fins de aplicação de banimento, evitando negação de serviço contra IPs de terceiros.

#### Scenario: Detecção de IP direto na camada de transporte
- **WHEN** uma requisição web gera falhas consecutivas e o log registra o IP de conexão real do cliente
- **THEN** o detector extrai o IP de conexão real e aplica a contagem de falhas normalmente.
