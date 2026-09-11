## Context

Adição de proteção contra varredura de portas (Port Scan Detection / Port Tracking) e empacotamento operacional de serviço para Linux (Systemd & Installer script).

## Goals / Non-Goals

**Goals:**
- Logging inteligente no `nftables` de pacotes TCP SYN em portas não listadas em `tcp_in`.
- Parser de mensagens de kernel `fwbull-scan: SRC=<ip> DST=... PROTO=TCP DPT=<port>` com acionamento do banimento temporário.
- Arquivo `systemd/fwbull.service` robusto e script de automação `scripts/install.sh`.

**Non-Goals:**
- Implementação de analisador de pacotes L7 DPI completo nesta etapa.

## Decisions

### 1. Detecção no Nftables sem Overhead de CPU
- **Decisão**: Apenas novos pacotes (`tcp flags syn / fin,syn,rst,ack syn`) em portas fechadas disparam log do kernel. Tráfego normal estabelecido não gera log.

### 2. Automação de Instalação e Systemd
- **Decisão**: Instalar binário em `/usr/local/sbin/fwbull` e arquivo de serviço em `/etc/systemd/system/fwbull.service`.
