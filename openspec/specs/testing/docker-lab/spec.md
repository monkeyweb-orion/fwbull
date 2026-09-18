## Purpose

Ambiente isolado de testes e validação com containers Docker para simulação de cenários reais de rede, ataques de força bruta, port scans e medição de consumo de recursos.

## Requirements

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

### Requirement: Suíte de testes de estresse de alto rendimento e saturação de kernel
The system SHALL provide automated stress testing scripts (`tests/docker-lab/stress_test.sh` and `tests/docker-lab/chaos_test.sh`) capable of evaluating kernel nftables set saturation up to 1,000,000 IP entries, high-frequency concurrent add/expire churn, Layer 3/4 packet storms (SYN floods, UDP amplification, ICMP storms), and connection tracking limits.

#### Scenario: Saturação massiva de conjunto no kernel
- **WHEN** o script de teste injeta um milhão de IPs e CIDRs nos conjuntos do nftables
- **THEN** o kernel aloca e carrega a tabela sem erros de estouro de buffer Netlink (ENOBUFS) e as regras continuam filtrando pacotes em tempo constante O(1).

#### Scenario: Sobrecarga e tempestade de pacotes L3 e L4
- **WHEN** o container cliente dispara rajadas de SYN flood, UDP amplification e ICMP flood contra o servidor
- **THEN** o firewall bloqueia e descarta o tráfego malicioso nas portas fechadas e o tráfego legítimo em portas autorizadas (ex: HTTP 80) continua respondendo sem interrupção.

### Requirement: Testes de resiliência a ReDoS, payloads malformados e injeção de caos
The system SHALL validate daemon resilience against catastrophic regex backtracking (ReDoS), oversized log lines (100KB+), malformed Unicode/null bytes, unexpected process termination (`kill -9`), and testing mode anti-lockout rollback under 100% CPU load.

#### Scenario: Evasão e ReDoS no analisador de logs do LFD
- **WHEN** payloads desenhados para provocar backtracking catastrófico e linhas de 100KB são injetados no log de autenticação
- **THEN** o daemon processa as linhas sem congelamento de thread, sem pânico e sem ultrapassar os limites de memória configurados.

#### Scenario: Recuperação após falha abrupta do processo
- **WHEN** o processo do daemon fwbull é finalizado abruptamente via SIGKILL durante tráfego ativo e reiniciado em seguida
- **THEN** as regras do nftables no kernel permanecem ativas garantindo fail-safe, e a reinicialização recompõe o estado sem duplicação de regras ou travamentos.

#### Scenario: Reversão automática de bloqueio de segurança em modo de teste
- **WHEN** uma regra com bloqueio acidental de acesso administrativo é aplicada em modo de teste sob carga de CPU
- **THEN** o temporizador de segurança reverte automaticamente as alterações restaurando a conectividade.

### Requirement: Admin REST API Testing Support in Docker Environment
The Docker Compose test lab SHALL expose the Admin API port to the host machine and provide an automated validation script (`tests/docker-lab/test_api.sh`) for regression testing of all HTTP REST endpoints.

#### Scenario: Automated execution of REST API tests
- **WHEN** an operator runs `bash tests/docker-lab/test_api.sh` against the active Docker Compose environment
- **THEN** the script validates authentication with valid and invalid tokens, status querying (`GET /api/v1/status`), ban creation (`POST /api/v1/bans`), ban listing (`GET /api/v1/bans`), unbanning (`DELETE /api/v1/bans/{ip}`), and rule reload (`POST /api/v1/reload`), exiting with code 0 on success.

### Requirement: Suíte de simulação de Alta Disponibilidade (HA) e Failover no Docker Lab
The system SHALL provide an automated Docker Compose testing environment (`tests/docker-lab/ha/`) composed of two fwbull nodes with keepalived and conntrackd, a client container, and a target destination container, supporting network chaos injection and TCP connection state validation.

#### Scenario: Simulação de failover TCP stateful contínuo
- **WHEN** um cliente mantém uma conexão TCP contínua através do IP Virtual (VIP) e o nó Master primário sofre terminação abrupta (`docker kill`)
- **THEN** o nó Backup assume o VIP em menos de 1 segundo, comita o estado conntrack sincronizado e a conexão TCP do cliente prossegue sem interrupção nem reset de socket (RST).

#### Scenario: Simulação de propagação de ban em failover
- **WHEN** um nó Master aplica um banimento em um IP atacante e ocorre um failover imediato para o nó Backup
- **THEN** as requisições subsequentes do atacante contra o novo Master são rejeitadas de imediato, confirmando a replicação do ban via cluster mesh.

#### Scenario: Simulação de degradação e partição de rede no cluster
- **WHEN** uma partição temporária ou latência/perda de pacotes é injetada no link de sincronização via `tc netem`
- **THEN** o cluster descarta pacotes fora da janela anti-replay, e ao restaurar o enlace o sistema reconverge os estados sem entrar em loop de mensagens.


