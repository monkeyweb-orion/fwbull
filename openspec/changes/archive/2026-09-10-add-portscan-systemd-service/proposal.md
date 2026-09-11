## Why

Para aproximar o `fwbull` da robustez completa do CSF em servidores em produção, são necessários dois pilares essenciais:
1. **Detecção Ativa de Port Scan (Port Tracking)**: Identificar e banir automaticamente atacantes que executam varreduras de portas fechadas (ex: scans Nmap, bots procurando vulnerabilidades) antes que tentem ataques de força bruta.
2. **Integração Operacional com o Sistema Operacional (Systemd Service & Packaging)**: Arquivo de unidade systemd para inicialização automática no boot do Linux com controle seguro de privilégios (`CAP_NET_ADMIN`).

## What Changes

- **Detecção de Port Scan no Nftables & Watcher (`src/portscan/mod.rs`)**:
  - Geração de regras no `nftables` que logram e contam tentativas de conexão para portas não abertas com prefixo configurável (ex: `fwbull-scan: `).
  - Parser dedicado no daemon para extrair o IP de origem dos eventos de drop/scan do syslog/kernel log e aplicar banimento temporário automático via `temp_deny_ipv4` / `temp_deny_ipv6`.
- **Configuração de Port Scan no `fwbull.toml` (`[portscan]`)**:
  - Parâmetros: `enabled`, `max_scans` (ex: 3 portas fechadas tocadas), `scan_window_secs` (ex: 60s), `temp_ban_secs` (ex: 7200s = 2h).
- **Unidade de Serviço Systemd (`systemd/fwbull.service`)**:
  - Arquivo de unidade pronto para produção com inicialização controlada, reinício automático em caso de falha e `Type=simple`.
- **Script de Instalação e Desinstalação (`scripts/install.sh`)**:
  - Compilação otimizada, instalação do binário em `/usr/local/sbin/fwbull`, criação do diretório de configuração `/etc/fwbull/` e ativação do serviço no `systemd`.

## Capabilities

### New Capabilities
- `portscan/detection`: Detecção e mitigação automática de varreduras de portas em tempo real.
- `service/systemd`: Gerenciamento do ciclo de vida como daemon do sistema operacional Linux.

### Modified Capabilities
- `firewall/ruleset`: Inclusão de regras específicas de logging para detecção de port scan em portas fechadas.

## Impact

- **Segurança**: Bloqueia atacantes na fase de reconhecimento (antes da exploração).
- **Operação**: Permite controle nativo com `systemctl start/stop/status fwbull`.
