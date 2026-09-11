## Purpose

Ambiente isolado de testes e validação com containers Docker para simulação de cenários reais de rede, ataques de força bruta, port scans e medição de consumo de recursos.

## ADDED Requirements

### Requirement: Ambiente de rede isolado multi-container
O sistema DEVE fornecer um ambiente composto por servidor alvo (com permissão `CAP_NET_ADMIN` e nftables ativo) e cliente/atacante, conectados por rede virtual dedicada.

#### Scenario: Subida do laboratório de testes
- **WHEN** o comando `docker compose up -d` for executado no diretório do laboratório
- **THEN** os containers de servidor e cliente são inicializados e conseguem se comunicar pela rede virtual.

### Requirement: Testes automatizados de conformidade de segurança
O sistema DEVE prover um script de teste que executa e valida os cenários de liberação de portas, bloqueio de força bruta pelo LFD e detecção de port scan.

#### Scenario: Validação de bloqueio do LFD em container
- **WHEN** o cliente executa tentativas consecutivas de autenticação incorreta via SSH contra o servidor
- **THEN** o LFD detecta a falha, aplica o banimento temporário e as tentativas seguintes sofrem timeout imediato.
