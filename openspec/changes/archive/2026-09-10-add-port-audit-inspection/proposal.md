## Why

Administradores de servidores frequentemente enfrentam dificuldades para correlacionar quais processos e daemons locais estão ouvindo em portas de rede com as regras de liberação/bloqueio ativas no firewall. Isso pode gerar serviços acidentalmente bloqueados (ex: uma API que não responde) ou portas liberadas no firewall sem necessidade.

Esta mudança introduz o módulo de **Auditoria e Inspeção de Portas** (`fwbull audit` / `fwbull check-ports`), permitindo escanear sockets abertos no kernel Linux (`/proc/net/tcp`, `/proc/net/udp`), mapear o PID e nome do executável, e apresentar um diagnóstico claro sobre a cobertura das regras do firewall.

## What Changes

- **Coletor de Sockets em Escuta (`src/audit/proc.rs`)**:
  - Leitura direta e sem overhead de `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/udp`, `/proc/net/udp6`.
  - Mapeamento de endereço de bind (`0.0.0.0`, `127.0.0.1`, `::1`, etc.) e número da porta.
  - Associação com o PID e nome do processo correspondente via varredura dos inodes em `/proc/[pid]/fd/*` e `/proc/[pid]/comm`.
- **Analisador de Cobertura de Firewall (`src/audit/analyzer.rs`)**:
  - Classificação do estado de cada porta:
    - **`ALLOWED`**: Serviço ativo e porta aberta em `tcp_in`/`udp_in`.
    - **`BLOCKED`**: Serviço ativo ouvindo em interface pública (`0.0.0.0` ou IP externo), mas porta bloqueada pelo firewall.
    - **`LOCAL_ONLY`**: Serviço ouvindo apenas em loopback (`127.0.0.1` ou `::1`).
    - **`UNUSED_ALLOW`**: Porta liberada na configuração do firewall, porém sem nenhum processo escutando no momento.
- **Comando CLI de Auditoria (`fwbull audit`)**:
  - Exibição de tabela colorida e formatada no terminal com sumário executivo e recomendações para o operador.

## Capabilities

### New Capabilities
- `audit/port-inspection`: Inspeção e correlação entre sockets abertos no sistema operacional e regras declarativas do firewall.

### Modified Capabilities
- `cli/commands`: Adição do comando `fwbull audit` / `check-ports`.

## Impact

- **Usabilidade**: Permite diagnósticos rápidos de conectividade sem precisar instalar ferramentas extras (`lsof`, `netstat`, `nmap`).
- **Segurança**: Auxilia na redução da superfície de ataque (portas desnecessárias) e alerta sobre serviços expostos.
