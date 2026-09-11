## Context

Criação de um laboratório de testes end-to-end em Docker para validação do `fwbull` com `nftables`, LFD e auditoria de portas.

## Goals / Non-Goals

**Goals:**
- Imagem Docker Debian/Ubuntu enxuta com compilação multi-stage do `fwbull` ou montagem do binário compilado.
- Setup de `rsyslog` ou visualizador de logs no container para alimentar o `/var/log/auth.log` com eventos reais do `sshd`.
- Script automatizado de asserções em bash com cores e relatórios de status.

**Non-Goals:**
- Criação de cluster Kubernetes (Docker Compose é leve e suficiente para VPS testing).
