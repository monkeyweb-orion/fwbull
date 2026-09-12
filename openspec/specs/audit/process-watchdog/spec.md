## Purpose

Monitora continuamente os processos em execução no sistema operacional com alta performance e baixo overhead para identificar anomalias de uso de recursos, processos de longa duração, execução não autorizada em diretórios temporários e proteção contra PID recycling.

## Requirements

### Requirement: Detecção de processos em diretórios temporários
O watchdog de processos DEVE inspecionar os executáveis dos processos ativos (`/proc/<pid>/exe`) e identificar quando um processo estiver executando a partir de diretórios temporários ou voláteis (`/tmp`, `/dev/shm`, `/var/tmp`), disparando um evento de segurança e opcionalmente encerrando o processo suspeito se configurado.

#### Scenario: Detecção e encerramento de binário executando em /tmp
- **WHEN** um processo é iniciado com seu binário ou script localizado em `/tmp/malware`
- **THEN** o watchdog detecta o caminho do executável na varredura periódica, emite um evento `ProcessAlert` no barramento de eventos e, se `kill_process = true`, envia sinal SIGKILL para o processo.

### Requirement: Limites de tempo de execução e memória de processos
O watchdog DEVE verificar se processos de usuários não ignorados excedem os limites configurados de tempo de execução contínuo (`max_runtime_secs`) ou consumo de memória residente (`max_rss_mb`).

#### Scenario: Alerta de processo com consumo excessivo de memória
- **WHEN** um processo de usuário atinge um consumo de memória residente superior a `max_rss_mb`
- **THEN** o watchdog registra um alerta de uso abusivo de recursos e publica o evento estruturado correspondente.

### Requirement: Lista de exclusão de processos legítimos
O sistema DEVE permitir a configuração de listas de processos ignorados (`ignore_processes` / `pignore`), casando por nome de executável, caminho completo, prefixo ou usuário para evitar alarmes falsos em serviços essenciais do sistema.

#### Scenario: Ignorar processo listado na configuração
- **WHEN** um processo como `mysqld` ou `nginx` excede o tempo padrão de execução mas seu nome consta em `ignore_processes`
- **THEN** o watchdog não emite alertas nem encerra o processo legítimo.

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
