## Why

A emissão de logs sem limitação de taxa no kernel Linux para pacotes descartados (`log_dropped_packets`) e detecção de varreduras (`portscan`) expõe o servidor a ataques de negação de serviço induzidos por logs (*Log DoS*), onde tempestades de pacotes (SYN/UDP floods ou scans agressivos) saturam a CPU com context switching e travam o subsistema de disco via `systemd-journald`/`rsyslog`. A introdução de rate limiting nativo no `nftables` via *Token Bucket* garante amostragem forense com proteção estrita de recursos.

## What Changes

- **Novos parâmetros de configuração**:
  - `log_rate_limit` no bloco `[general]` (default: `"10/minute"`) para definir a taxa máxima de logs de descarte.
  - `log_burst_limit` no bloco `[general]` (default: `5`) para controlar o burst inicial permitido.
  - Suporte a rate limiting correspondente nas regras de log de `[portscan]`.
- **Compilador de regras `nftables` (`src/firewall/ruleset.rs`)**:
  - Emissão de diretivas `limit rate <rate> burst <burst> packets log prefix "..." level warn` em substituição aos logs irrestritos.
- **Validação e Defaults**:
  - Validação da sintaxe de taxa (`X/second`, `X/minute`, `X/hour`, `X/day`).

## Capabilities

### Modified Capabilities
- `firewall/ruleset`: Atualiza os requisitos de compilação de regras de log para incluir obrigatoriamente a cláusula de limitação de taxa (`limit rate ... burst ... packets`).

## Impact

- **Configuração (`src/config/mod.rs`)**: Novos campos em `GeneralConfig` e `PortscanConfig`.
- **Compilador (`src/firewall/ruleset.rs`)**: Geração de regras nftables atualizada com rate limiting.
- **Perfis e Exemplos (`fwbull.toml`, `examples/profiles/`)**: Atualização dos arquivos com os novos parâmetros.
- **Testes (`tests/`)**: Testes unitários para validar a compilação das diretivas de rate limiting.
