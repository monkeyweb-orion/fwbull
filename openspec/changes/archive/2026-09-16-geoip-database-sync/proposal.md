## Why

Atualmente, o subsistema GeoIP do `fwbull` depende da existência prévia de arquivos manuais de zona (`.zone`/`.cidr`) no sistema de arquivos do host (`/var/lib/fwbull/geoip`), operando com sets vazios ou falhas silenciosas caso a base não esteja instalada. Para oferecer uma experiência corporativa completa e autônoma — semelhante a firewalls consagrados como CSF/LFD e appliances pfSense —, o `fwbull` precisa sincronizar, validar e atualizar automaticamente essas bases de dados de geolocalização sem exigir intervenção manual, chaves pagas ou reinicialização do firewall.

## What Changes

- **CLI de Gerenciamento GeoIP (`fwbull geoip`)**:
  - `fwbull geoip update`: Subcomando para download e compilação atômica de arquivos de zona dos países configurados (`cc_deny`, `cc_allow`, `cc_allow_ports`).
  - `fwbull geoip status`: Subcomando para inspecionar bases carregadas, data da última atualização, total de subredes CIDR e integridade dos arquivos locais.
- **Sincronizador Automático de Zonas (Zero-Friction Engine)**:
  - Download resiliente via HTTPS com fontes abertas padrão (IPdeny / DB-IP) sem necessidade de cadastro ou tokens de API.
  - Download direcionado sob demanda: baixa e processa apenas os países declarados no `fwbull.toml`, minimizando tráfego de rede e tempo de compilação.
  - Escrita atômica em disco (`.tmp` -> rename) para evitar arquivos corrompidos durante falhas de rede ou interrupções.
- **Recarregamento Atômico de Sets no Kernel**:
  - Atualização dos conjuntos `cc_deny_ipv4`, `cc_deny_ipv6` e `cc_port_*` no `nftables` em tempo real e sem perda de pacotes ou interrupção de conexões ativas.
- **Automação no Daemon e Systemd**:
  - Parâmetros opcionais `auto_update` e `update_interval_days` na seção `[geoip]` do `fwbull.toml` para agendamento periódico no daemon.
  - Validação na inicialização: caso o GeoIP esteja habilitado mas a base local esteja ausente, o daemon realiza a sincronização inicial automaticamente.
- **Suíte de Testes Automatizados de Atualização GeoIP**:
  - Testes de integração ponta a ponta simulando servidores remotos de zonas para validar o download real, escrita e atualização de arquivos `.zone` em disco.
  - Validação de integridade de timestamps, sobrescrita atômica sem corrupção e persistência de arquivos anteriores em caso de falha de rede.

## Capabilities

### New Capabilities
<!-- Nenhuma capability nova, pois estende o subsistema de firewall e a CLI existente -->

### Modified Capabilities
- `firewall/geoip`: Adiciona requisitos para sincronização remota automática e periódica de zonas de países, validação de integridade de CIDRs, escrita atômica em disco, testes de atualização de arquivos e recarga a quente nos sets do `nftables`.
- `cli/commands`: Adiciona os subcomandos `fwbull geoip update` e `fwbull geoip status` para gerenciamento operacional de bases de geolocalização.

## Impact

- **CLI (`src/cli/mod.rs`, `src/cli/geoip.rs`)**: Novos comandos sob o namespace `geoip`.
- **Motor GeoIP (`src/firewall/geoip.rs`)**: Adição de cliente de sincronização HTTPS, validação de integridade e utilitários de metadados/status da base local.
- **Configuração (`src/config/mod.rs`)**: Novos campos em `GeoIpConfig` (`auto_update`, `update_interval_days`, `source_url_v4`, `source_url_v6`).
- **Daemon (`src/main.rs`)**: Verificação de primeiro boot com GeoIP habilitado e agendador em background de atualização periódica.
- **Testes (`tests/geoip_sync_integration.rs`)**: Nova suíte de testes de integração executando downloads simulados e atualizações reais de arquivos de zona no sistema de arquivos.
