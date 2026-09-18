## Why

Embora o `fwbull` possua um despachante assíncrono de scripts e suporte a sockets IPC, não existe um perfil de demonstração oficial nem exemplos completos de plugins Python para casos de uso comuns de segurança (notificadores com Rich Embeds para Discord/Slack/Telegram, forwarder para SIEM/Elasticsearch e consumidor de streaming de eventos via Unix Domain Socket). Esta mudança fornece perfis, plugins funcionais e documentação técnica completa.

## What Changes

- **Novo Perfil de Produção**: `examples/profiles/12-python-security-automation.toml` demonstrando a configuração completa de hooks de notificação, timeouts e concorrência máxima de scripts.
- **Plugins Python Demonstrativos em `examples/plugins/`**:
  - `discord_slack_notifier.py`: Envio de alertas de segurança com formatação rica (Embeds/Cores) para Webhooks do Discord e Slack.
  - `siem_elasticsearch_forwarder.py`: Encaminhamento de eventos em JSON estruturado para Elasticsearch, OpenSearch ou Logstash.
  - `ipc_stream_consumer.py`: Daemon Python cliente que consome eventos em tempo real do socket Unix Domain (`/var/run/fwbull/events.sock`).
- **Guia de Extensibilidade**: `docs/09-python-plugins-and-extensibility.md` detalhando placeholders (`{ip}`, `{service}`, `{reason}`, `{ports}`, `{timestamp}`), variáveis de ambiente e melhores práticas de execução assíncrona.

## Capabilities

### Modified Capabilities
- `events/notifications`: Formaliza e documenta os placeholders suportados e variáveis de ambiente injetadas nos subprocessos de plugins Python.

## Impact

- **Exemplos e Perfis**: Adição de `examples/profiles/12-python-security-automation.toml` e plugins em `examples/plugins/`.
- **Documentação**: Adição do guia `docs/09-python-plugins-and-extensibility.md`.
- **Testes**: Validação de parsing do novo perfil na suíte de testes existente.
