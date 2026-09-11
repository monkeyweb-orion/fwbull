## 1. DoS Configuration & Nftables Rule Compilation

- [x] 1.1 Adicionar seções `[synflood]`, `[connlimit]`, `[portflood]`, `[icmp_rate]` e campos de `ignore_ips`/`perm_block` em `src/config/mod.rs`.
- [x] 1.2 Atualizar `src/firewall/ruleset.rs` para compilar regras nativas de SYN flood, Connlimit, Portflood e ICMP rate limit.
- [x] 1.3 Criar testes unitários para a compilação das regras de DoS no ruleset.

## 2. LFD Ignore List & Permanent Escalation

- [x] 2.1 Implementar `src/lfd/ignore.rs` para checagem de IPs e subredes isentas de banimento.
- [x] 2.2 Implementar `src/lfd/escalation.rs` para rastrear histórico de bans temporários e promover a ban permanente ao atingir o limiar.
- [x] 2.3 Expandir `src/lfd/detector.rs` com padrões para Nginx (404 scans) e Mail (Postfix/Dovecot auth failures).
- [x] 2.4 Criar testes unitários para o Ignore List, Escalação e novos detectores.

## 3. Daemon Integration & End-to-End Validation

- [x] 3.1 Conectar a ignore list e a escalação permanente no loop do `fwbull daemon` em `src/main.rs`.
- [x] 3.2 Atualizar o arquivo de configuração de exemplo `fwbull.toml`.
- [x] 3.3 Executar bateria completa de testes unitários e de integração (`cargo test`).
