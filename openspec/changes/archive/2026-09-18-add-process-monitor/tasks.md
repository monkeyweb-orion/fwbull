## 1. Configuração e Modelagem

- [x] 1.1 Criar a estrutura de configuração `ProcessMonitorConfig` em `src/config/` com suporte a deserialização de `[process_monitor]`, campos `enabled`, `action`, `forbidden_paths`, `detect_deleted_binaries`, `ignore_paths`, `ignore_users`, `ignore_executables`.
- [x] 1.2 Atualizar o arquivo de exemplo `fwbull.toml` e documentação de configuração com a seção `[process_monitor]`.

## 2. Implementação do Netlink Connector

- [x] 2.1 Implementar `src/process_monitor/connector.rs` com a abertura de socket Netlink `NETLINK_CONNECTOR` e subscrição ao `CN_IDX_PROC`.
- [x] 2.2 Implementar parser de mensagens Netlink decodificando eventos de `PROC_EVENT_EXEC` e `PROC_EVENT_EXIT`.

## 3. Mecanismo de Inspeção e Ação

- [x] 3.1 Implementar `src/process_monitor/inspector.rs` para resolução de `/proc/<pid>/exe`, verificação de `(deleted)`, conferência contra `forbidden_paths` e filtros de whitelist.
- [x] 3.2 Implementar `src/process_monitor/actions.rs` para execução de respostas (`log`, emissão de evento interno `ProcessAnomalyDetected`, e envio de `SIGKILL` quando configurado `kill`).
- [x] 3.3 Integrar o loop assíncrono do monitor de processos no ciclo de vida de daemons em `src/main.rs`.

## 4. Testes e Validação

- [x] 4.1 Adicionar testes unitários para regras de correspondência de caminhos proibidos, detecção de strings `(deleted)` e whitelists.
- [x] 4.2 Adicionar testes de integração simulando parsing de pacotes `proc_event` do Netlink.

