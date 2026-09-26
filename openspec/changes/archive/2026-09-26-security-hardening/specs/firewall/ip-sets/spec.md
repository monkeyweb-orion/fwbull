## ADDED Requirements

### Requirement: Sanitização e proteção contra injeção de comandos em comentários de sets
The system SHALL / O subsistema de gerenciamento de sets DEVE sanitizar e validar estritamente quaisquer comentários associados a elementos de sets no nftables antes de montar argumentos de comando, e MUST rejeitar ou remover quebras de linha (`\n`), aspas (`"`, `'`) e caracteres de controle ou delimitadores de sintaxe do nftables (como `{`, `}`, `;`).

#### Scenario: Comentário contendo caracteres de quebra de sintaxe
- **WHEN** uma solicitação de banimento inclui um comentário contendo aspas duplas, ponto-e-vírgula ou quebras de linha (ex: `attacker" } ; drop #`)
- **THEN** o gerenciador sanitiza a string permitindo apenas caracteres seguros antes de invocar o comando do nftables, evitando injeção de comandos ou regras espúrias.

#### Scenario: Comentário válido padrão
- **WHEN** um banimento temporário ou permanente é criado com o comentário `LFD brute-force ban on sshd`
- **THEN** o comentário é preservado e inserido como metadado legível associado ao elemento no set do nftables.
