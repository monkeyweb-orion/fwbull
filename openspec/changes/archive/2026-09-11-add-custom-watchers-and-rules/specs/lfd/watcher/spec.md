## ADDED Requirements

### Requirement: Suporte a múltiplos watchers de log simultâneos
O daemon LFD DEVE ser capaz de inicializar e executar múltiplos watchers assíncronos concorrentes, cada um monitorando um caminho de arquivo de log distinto com seu próprio buffer, tolerância a logrotate e parâmetros de rate limit.

#### Scenario: Execução concorrente de múltiplos arquivos de log
- **WHEN** a configuração define múltiplos watchers em `[[lfd.watchers]]`
- **THEN** o daemon instancia uma task assíncrona independente para cada arquivo configurado, processando eventos em paralelo sem interferência mútua.
