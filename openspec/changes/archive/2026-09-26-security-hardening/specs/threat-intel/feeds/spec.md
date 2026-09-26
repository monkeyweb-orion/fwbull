## ADDED Requirements

### Requirement: Filtragem de bogons e sub-redes críticas em feeds
The system SHALL / O subsistema de sincronização de feeds DEVE descartar explicitamente quaisquer sub-redes perigosas ou reservadas recebidas de feeds externos, incluindo rotas padrão (`0.0.0.0/0`, `::/0`), endereços de loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`) e endereços contidos na allowlist configurada, impedindo blackhole acidental do tráfego do host.

#### Scenario: Feed contendo rota padrão 0.0.0.0/0
- **WHEN** um feed externo remoto inclui por erro ou corrupção a sub-rede `0.0.0.0/0` ou `::/0`
- **THEN** o parser descarta a sub-rede com log de aviso e não a insere nos sets do nftables.

### Requirement: Limite de tamanho de download contra exaustão de memória
The system SHALL / O cliente HTTP de sincronização de feeds DEVE limitar o volume máximo de bytes lidos por feed (teto configurável, padrão 20MB), abortando downloads desproporcionais para proteger a memória do processo contra ataques de negação de serviço.

#### Scenario: Resposta remota com tamanho excessivo
- **WHEN** um servidor remoto responde com um arquivo superior ao limite de 20MB
- **THEN** o worker interrompe a leitura, registra um aviso em log e descarta o conteúdo corrompido, preservando a estabilidade da memória do daemon.
