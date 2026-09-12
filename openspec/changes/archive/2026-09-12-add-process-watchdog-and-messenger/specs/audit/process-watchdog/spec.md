## Purpose

Monitora continuamente os processos em execução no sistema operacional para identificar anomalias de uso de recursos, processos de longa duração e execução não autorizada em diretórios temporários.

## ADDED Requirements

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
