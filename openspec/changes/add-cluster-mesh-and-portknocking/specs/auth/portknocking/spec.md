## Purpose

Fornece mecanismo de abertura dinâmica e temporária de portas sensíveis (Port Knocking) mediante recebimento de sequência predefinida de conexões de teste em portas fechadas.

## ADDED Requirements

### Requirement: Sequência de autenticação por Port Knocking
O sistema DEVE permitir a definição de regras de knocking (`[portknocking.services]`), contendo uma sequência ordenada de portas e protocolos (`sequence = [7000, 8000, 9000]`), janela de tolerância temporal (`window_secs`) e porta de destino a ser liberada (`target_port`).

#### Scenario: Conclusão bem-sucedida da sequência de batidas
- **WHEN** um IP de origem envia pacotes para a sequência exata de portas dentro do intervalo de tempo estipulado em `window_secs`
- **THEN** o sistema adiciona o IP de origem ao set temporário de permissão para a `target_port` pelo período configurado em `open_secs`.

#### Scenario: Sequência incorreta ou expirada
- **WHEN** um IP de origem toca uma porta fora de ordem ou excede o tempo limite da janela entre batidas
- **THEN** o progresso da sequência do IP é resetado e nenhum acesso adicional é liberado.
