#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later OR MIT
# Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
# Assisted by: Gemini AI
#
# Script de verificação e injeção do cabeçalho de licença nos arquivos Rust (.rs)

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FIX_MODE=false

if [[ "${1:-}" == "--fix" ]]; then
    FIX_MODE=true
fi

HEADER='/*
 * SPDX-License-Identifier: GPL-3.0-or-later OR MIT
 * Copyright (C) 2026 Fernando Rodrigues <fernando@monkey.eng.br>
 * Assisted by: Gemini AI
 */'

# Encontra todos os arquivos .rs rastreados ou existentes em src, tests e benches
find_rs_files() {
    if git -C "$REPO_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        git -C "$REPO_ROOT" ls-files '*.rs'
    else
        find "$REPO_ROOT/src" "$REPO_ROOT/tests" "$REPO_ROOT/benches" -type f -name '*.rs' 2>/dev/null || true
    fi
}

FAILED_FILES=()
CHECKED_COUNT=0

while IFS= read -r rel_file; do
    [[ -z "$rel_file" ]] && continue
    full_path="$REPO_ROOT/$rel_file"
    [[ ! -f "$full_path" ]] && continue

    CHECKED_COUNT=$((CHECKED_COUNT + 1))
    
    # Lê as primeiras 5 linhas do arquivo
    FIRST_5_LINES="$(head -n 5 "$full_path" | sed -e 's/[[:space:]]*$//')"

    if [[ "$FIRST_5_LINES" == "$HEADER" ]]; then
        continue
    fi

    if [[ "$FIX_MODE" == true ]]; then
        echo "Corrigindo cabeçalho em: $rel_file"
        tmp_file="$(mktemp)"
        printf '%s\n\n' "$HEADER" > "$tmp_file"
        cat "$full_path" >> "$tmp_file"
        mv "$tmp_file" "$full_path"
    else
        echo "Cabeçalho ausente ou incorreto em: $rel_file"
        FAILED_FILES+=("$rel_file")
    fi
done < <(find_rs_files)

if [[ "$FIX_MODE" == true ]]; then
    echo "✓ Processamento de cabeçalhos concluído para $CHECKED_COUNT arquivos."
    exit 0
fi

if [[ ${#FAILED_FILES[@]} -gt 0 ]]; then
    echo ""
    echo "ERRO: ${#FAILED_FILES[@]} de $CHECKED_COUNT arquivos .rs não possuem o cabeçalho oficial de licença/atribuição."
    echo "Execute '$0 --fix' para aplicar o cabeçalho automaticamente."
    exit 1
fi

echo "✓ Todos os $CHECKED_COUNT arquivos .rs possuem o cabeçalho de licença oficial."
exit 0
