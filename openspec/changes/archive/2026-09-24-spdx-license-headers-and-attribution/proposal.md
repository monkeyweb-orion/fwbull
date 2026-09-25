## Why

O código-fonte do fwbull atualmente não possui cabeçalhos padronizados de licenciamento e direitos autorais nos arquivos de código-fonte (`.rs`), o que pode gerar ambiguidades legais para operadores, empacotadores de distribuições Linux e ferramentas automatizadas de análise de conformidade de código (SCA / REUSE / SBOM). Além disso, é desejável estabelecer formalmente o reconhecimento da co-autoria e auxílio de desenvolvimento pelo modelo Gemini AI, bem como garantir que todo novo arquivo criado no projeto já nasça em conformidade com o padrão estabelecido.

## What Changes

- **Padronização de Cabeçalho SPDX e Autoria**: Aplicação do cabeçalho oficial de licença e atribuição em todos os arquivos de código-fonte Rust existentes (`src/**/*.rs`, `benches/`, `tests/`):
  ```rust
  /*
   * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
   * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
   * Assisted by: Gemini AI
   */
  ```
- **Padronização e Automação para Novos Arquivos**:
  - Criação de mecanismo de validação (script de verificação ou hook de linting) que checa a presença do cabeçalho padrão em arquivos `.rs`.
  - Instruções e templates para que novos arquivos já sejam gerados com a definição aprovada.
- **Harmonização de Metadados e Documentação**:
  - Atualização do `Cargo.toml` para alinhar o campo `authors` com `["Fernando Rodrigues <fernando@monkey.eng.br>"]`.
  - Inclusão de menção à assistência do Gemini AI e detalhes de licenciamento na documentação do projeto (`README.md` / `AUTHORS`).

## Capabilities

### New Capabilities

*(Nenhuma nova capacidade de runtime do firewall; mudança de governança, conformidade e ferramental de desenvolvimento).*

### Modified Capabilities

*(Nenhuma capacidade modificada em tempo de execução).*

## Impact

- **Código-fonte**: Adição de 5 linhas no topo de cada arquivo `.rs` do repositório.
- **Metadados**: Alinhamento do `Cargo.toml`.
- **Ferramental**: Adição de script de checagem de licença/cabeçalho para testes ou CI.
- **Compatibilidade e APIs**: Zero impacto na compilação, performance ou comportamento do firewall.
