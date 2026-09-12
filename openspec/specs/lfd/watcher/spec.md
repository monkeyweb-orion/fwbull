## Purpose

Provê leitura e streaming assíncrono de arquivos de log no Linux sem bloqueio de threads, com suporte automático à rotação de logs pelo logrotate.

## Requirements

### Requirement: Streaming em tempo real com tolerância a logrotate
O sistema DEVE ler continuamente novas linhas anexadas ao arquivo de log configurado e detectar quando o arquivo for rotacionado ou truncado, reabrindo o arquivo sem interrupção do monitoramento.

#### Scenario: Nova linha gravada no log
- **WHEN** uma nova linha de log de autenticação é adicionada ao arquivo
- **THEN** o watcher processa a linha imediatamente e a despacha para o detector.

#### Scenario: Rotação de arquivo pelo logrotate
- **WHEN** o arquivo monitorado é movido/renomeado e um novo arquivo vazio é criado
- **THEN** o watcher detecta a mudança de descritor/tamanho e continua monitorando o novo arquivo sem travar ou perder novos eventos.

### Requirement: Suporte a múltiplos watchers de log simultâneos
O daemon LFD DEVE ser capaz de inicializar e executar múltiplos watchers assíncronos concorrentes, cada um monitorando um caminho de arquivo de log distinto com seu próprio buffer, tolerância a logrotate e parâmetros de rate limit.

#### Scenario: Execução concorrente de múltiplos arquivos de log
- **WHEN** a configuração define múltiplos watchers em `[[lfd.watchers]]`
- **THEN** o daemon instancia uma task assíncrona independente para cada arquivo configurado, processando eventos em paralelo sem interferência mútua.
