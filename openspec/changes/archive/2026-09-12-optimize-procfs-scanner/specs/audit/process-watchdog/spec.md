## Purpose

Fornece monitoramento contínuo de alta performance de processos no Linux, inspecionando o subsistema `/proc` com baixo overhead para detectar anomalias, execuções em diretórios voláteis e abusos de recursos, com mitigação de race conditions de PID recycling.

## ADDED Requirements

### Requirement: Descarte rápido e hierárquico de processos
O watchdog DEVE priorizar a resolução de executáveis (`/proc/<pid>/exe`) como primeiro passo da inspeção de cada PID, descartando imediatamente threads de kernel e processos presentes na lista de ignorados (`ignore_processes`) sem abrir arquivos de status ou memória adicionais.

#### Scenario: Kernel thread ou processo ignorado
- **WHEN** uma thread de kernel (sem symlink de executável) ou um binário listado em `ignore_processes` é encontrado em `/proc`
- **THEN** o scanner encerra a inspeção desse PID imediatamente no primeiro passo, evitando leituras adicionais de status, memória ou linha de comando.

### Requirement: Extração eficiente de identidade e recursos
O watchdog DEVE obter o UID do processo a partir dos metadados de sistema de arquivos do diretório `/proc/<pid>`, extrair a memória residente (RSS) a partir de `/proc/<pid>/statm` sem fazer parse de `/proc/<pid>/status`, e manter um cache em memória para resolução de nomes de usuários a partir do UID.

#### Scenario: Inspeção de memória e usuário de processo
- **WHEN** um processo ativo necessita de validação de limite de memória (`max_rss_mb`) ou usuário
- **THEN** o scanner lê o RSS diretamente da contagem de páginas de `statm` e resolve o nome do usuário através de cache local sem ler o arquivo `/etc/passwd` do disco a cada PID.

### Requirement: Detecção e terminação segura com proteção contra PID recycling
O watchdog DEVE detectar processos executando a partir de diretórios voláteis (`/tmp`, `/dev/shm`, `/var/tmp`) ou excedendo limites de memória e tempo de execução, e quando a terminação automática estiver habilitada (`kill_process = true`), DEVE validar a identidade do processo imediatamente antes do envio do sinal `SIGKILL` para prevenir o encerramento acidental de PIDs reciclados pelo kernel.

#### Scenario: Detecção de processo malicioso em diretório temporário
- **WHEN** um processo ativo é identificado executando com binário ou script originado em `/tmp`, `/dev/shm` ou `/var/tmp`
- **THEN** o watchdog publica o evento `ProcessAlert` no barramento e, se configurado para terminação, encerra o processo via sinal do sistema operacional.

#### Scenario: Prevenção contra encerramento de PID reciclado
- **WHEN** um processo suspeito detectado encerra sua execução e seu PID é reutilizado por um processo legítimo do sistema antes do sinal de terminação ser entregue
- **THEN** o mecanismo de terminação valida que o `starttime` ou identificador do processo mudou e cancela o envio do sinal, registrando a discrepância sem afetar o novo processo.

### Requirement: Execução assíncrona não bloqueante do scanner
O watchdog DEVE isolar as chamadas bloqueantes de leitura do sistema de arquivos `/proc` das threads principais de processamento de eventos assíncronos do daemon.

#### Scenario: Varredura de sistema com milhares de processos
- **WHEN** uma varredura periódica é acionada em um host com milhares de PIDs ativos
- **THEN** a operação de leitura e parse do `/proc` é executada em contexto bloqueante dedicado (`spawn_blocking`), mantendo o loop assíncrono livre para processamento de tráfego e regras de firewall.
