## Purpose

Provê leitura e streaming assíncrono de arquivos de log no Linux sem bloqueio de threads, com suporte automático à rotação de logs pelo logrotate.

## ADDED Requirements

### Requirement: Streaming em tempo real com tolerância a logrotate
O sistema DEVE ler continuamente novas linhas anexadas ao arquivo de log configurado e detectar quando o arquivo for rotacionado ou truncado, reabrindo o arquivo sem interrupção do monitoramento.

#### Scenario: Nova linha gravada no log
- **WHEN** uma nova linha de log de autenticação é adicionada ao arquivo
- **THEN** o watcher processa a linha imediatamente e a despacha para o detector.

#### Scenario: Rotação de arquivo pelo logrotate
- **WHEN** o arquivo monitorado é movido/renomeado e um novo arquivo vazio é criado
- **THEN** o watcher detecta a mudança de descritor/tamanho e continua monitorando o novo arquivo sem travar ou perder novos eventos.
