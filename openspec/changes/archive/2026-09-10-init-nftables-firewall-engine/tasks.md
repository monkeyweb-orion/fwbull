## 1. Project Setup & Configuration

- [x] 1.1 Inicializar o projeto Cargo (`Cargo.toml`) com as dependências (`tokio`, `clap`, `serde`, `toml`, `tracing`, `tracing-subscriber`, `ipnet`, `anyhow`, `thiserror`).
- [x] 1.2 Definir a estrutura do arquivo de configuração `fwbull.toml` e implementar o parser com validações de tipos (portas, ranges, IPs, booleanos).
- [x] 1.3 Criar testes unitários para o módulo de configuração.

## 2. Nftables Engine & Rule Generator

- [x] 2.1 Definir a trait `FirewallBackend` e tipos para representar ações e regras.
- [x] 2.2 Implementar o gerador de manifestos nftables (`ruleset.rs`) para compilar a configuração em regras atômicas da tabela `inet fwbull`.
- [x] 2.3 Implementar o backend executor de comandos `nft` com captura e tratamento de erros do sistema.
- [x] 2.4 Criar testes unitários para a compilação do ruleset do nftables.

## 3. IP Sets & Dynamic Management

- [x] 3.1 Implementar gerenciamento dos conjuntos de IP (`allow_ipv4`, `deny_ipv4`, `temp_deny_ipv4`, IPv6).
- [x] 3.2 Implementar adição e remoção atômica de elementos nos sets via CLI/motor.
- [x] 3.3 Implementar lógica de expiração e suporte a persistência em arquivo de listas (`allow.list`, `deny.list`).

## 4. CLI Interface & Testing Mode

- [x] 4.1 Implementar comandos CLI com `clap`: `start`, `stop`, `restart`, `status`, `list`.
- [x] 4.2 Implementar flags e comandos de manipulação rápida: `--deny`, `--allow`, `--temp-deny`, `--remove`.
- [x] 4.3 Implementar o temporizador de `testing_mode` para rollback automático de regras.
- [x] 4.4 Integrar o binário final e validar execução com testes de ponta a ponta.
