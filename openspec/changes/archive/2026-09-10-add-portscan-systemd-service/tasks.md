## 1. Portscan Configuration & Nftables Rule Update

- [x] 1.1 Adicionar seção `[portscan]` em `src/config/mod.rs` (`enabled`, `max_scans`, `scan_window_secs`, `temp_ban_secs`, `log_prefix`).
- [x] 1.2 Atualizar `src/firewall/ruleset.rs` para incluir regras de log de portscan (`fwbull-scan: `) para pacotes TCP SYN em portas não autorizadas.
- [x] 1.3 Criar testes unitários para a geração de regras com portscan.

## 2. Portscan Event Detector & Integration

- [x] 2.1 Implementar `src/portscan/mod.rs` para extrair IP de origem e porta de destino de mensagens de log do kernel (`SRC=... DPT=...`).
- [x] 2.2 Integrar o detector de portscan no loop do `fwbull daemon`.
- [x] 2.3 Criar testes unitários para o parser de portscan.

## 3. Systemd Service & Installer Automation

- [x] 3.1 Criar o arquivo de serviço `systemd/fwbull.service`.
- [x] 3.2 Criar o script de instalação/desinstalação `scripts/install.sh`.
- [x] 3.3 Validar build de release e executar testes de ponta a ponta.
