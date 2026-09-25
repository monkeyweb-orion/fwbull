# Diretrizes de Contribuição e Estilo de Código (fwbull)

## Cabeçalho Obrigatório em Arquivos Rust (.rs)

Todos os arquivos de código-fonte Rust (`.rs`) criados no projeto (sejam em `src/`, `tests/` ou `benches/`) **DEVEM** conter obrigatoriamente o seguinte cabeçalho de 5 linhas no topo absoluto do arquivo:

```rust
/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */
```

Um arquivo de template está disponível em `templates/license-header.rs.tpl`.

### Validação Automatizada

Para verificar se todos os arquivos estão em conformidade com o cabeçalho oficial:

```bash
./scripts/check-license-headers.sh
```

Para aplicar o cabeçalho automaticamente nos arquivos pendentes:

```bash
./scripts/check-license-headers.sh --fix
```
