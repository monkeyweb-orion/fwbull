## Context

Atualmente o repositório fwbull conta com dezenas de arquivos de código Rust em `src/`, `benches/` e `tests/` que não possuem nenhum cabeçalho padronizado de licença ou autoria. Conforme motivado em [proposal.md](proposal.md), foi aprovada a padronização no formato clássico de bloco C/Kernel com identificador SPDX, titularidade de direitos autorais de Fernando Rodrigues e reconhecimento de assistência da Gemini AI.

## Goals / Non-Goals

**Goals:**
- Inserir o cabeçalho padronizado no topo de todos os arquivos `.rs` do projeto sem corrupção de código ou de diretivas de compilador (como `#![allow(...)]` ou `#![deny(...)]`).
- Criar ferramenta de verificação contínua (`scripts/check-license-headers.sh`) para validar se todos os arquivos `.rs` possuem o cabeçalho exato.
- Criar instrução/template de criação de novos arquivos para uso diário por desenvolvedores e agentes de IA.
- Atualizar metadados de autoria no `Cargo.toml` e referências de agradecimento/atribuição no `README.md`.

**Non-Goals:**
- Alterar as licenças vigentes do projeto (permanece `GPL-3.0-or-later OR MIT`).
- Inserir cabeçalhos em arquivos binários, formatos estruturados de dados (JSON, TOML) ou documentação markdown comum.
- Instalar ferramentas externas pesadas de compliance no fluxo de desenvolvimento (manter script leve em Bash/Rust com dependências nativas).

## Decisions

### 1. Formato Exato do Cabeçalho de Licença
- **Decisão**: Utilizar o bloco estilo C/Kernel clássico com 5 linhas:
  ```rust
  /*
   * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
   * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
   * Assisted by: Gemini AI
   */
  ```
- **Alternativas consideradas**:
  - *Comentários de linha `//`*: Mais comum em Rust moderno, mas a opção de bloco clássico foi escolhida deliberadamente pelo usuário por sobriedade estética e consistência de projeto de sistemas operacionais.
  - *Identificador simples sem menção a IA*: Descartado para manter a transparência ética de co-desenvolvimento com modelos generativos.

### 2. Posição e Tratamento de Atributos Globais (Inner Attributes `#![...]`)
- **Decisão**: O cabeçalho deve ser colocado no topo absoluto do arquivo (linha 1). Em arquivos Rust contendo atributos de crate/módulo globais (ex: `#![cfg_attr(...)]` ou `#![allow(...)]`), o cabeçalho em comentário de bloco `/* ... */` precede esses atributos sem violar a gramática do compilador `rustc`.
- **Alternativas consideradas**:
  - Inserir após inner attributes: causaria inconsistência visual entre arquivos.

### 3. Automação e Prevenção para Novos Arquivos
- **Decisão**:
  1. Fornecer um script leve executável `scripts/check-license-headers.sh` que inspeciona todos os arquivos `.rs` rastreados pelo git ou diretório `src/`, retornando código de saída não-zero caso algum arquivo não contenha o cabeçalho exato.
  2. Integrar a checagem no pipeline de testes e na suíte de empacotamento.
  3. Adicionar regra de projeto e template documentado para geração de novos módulos.
- **Alternativas consideradas**:
  - *Depender de pre-commit hook obrigatório*: Hooks do git não são versionados automaticamente em `.git/hooks` na clonagem. O script centralizado no repositório funciona em CI, hooks locais e execução manual.

### 4. Harmonização de Metadados
- **Decisão**: Atualizar `Cargo.toml` de `authors = ["fwbull team"]` para `authors = ["Fernando Rodrigues <fernando@monkey.eng.br>"]` e adicionar breve nota de crédito no `README.md`.

## Risks / Trade-offs

- [Risco: Conflitos em branches/PRs concorrentes] → O lote de adição de cabeçalho altera apenas as primeiras linhas de cada `.rs`, tendo risco mínimo de conflito semântico.
- [Risco: Esquecimento de cabeçalho em novos arquivos futuros] → O script `check-license-headers.sh` detecta imediatamente arquivos omissos e pode ser acionado em CI.
