## ADDED Requirements

### Requirement: Subcomando de gerenciamento e atualização GeoIP (fwbull geoip update)
The system SHALL / O sistema DEVE fornecer o subcomando `fwbull geoip update` que realiza o download das zonas dos países configurados no `fwbull.toml`, valida sua integridade, salva em disco de forma atômica e opcionalmente recarrega os sets do firewall em execução.

#### Scenario: Atualização manual via CLI
- **WHEN** o operador executa `fwbull geoip update`
- **THEN** o sistema baixa as zonas necessárias para os países listados em `cc_deny`, `cc_allow` e `cc_allow_ports`, reportando na tela o número de subredes carregadas por país.

#### Scenario: Atualização com recarga no firewall ativo
- **WHEN** o operador executa `fwbull geoip update --reload` em um sistema com o daemon em execução
- **THEN** o sistema baixa as bases e aplica imediatamente a transação de atualização dos sets correspondentes no `nftables`.

### Requirement: Subcomando de inspeção de estado do GeoIP (fwbull geoip status)
The system SHALL / O sistema DEVE fornecer o subcomando `fwbull geoip status` para consultar o diretório configurado, a lista de países disponíveis localmente, a contagem de subredes IPv4/IPv6, a data da última modificação dos arquivos e se os países configurados no firewall estão cobertos.

#### Scenario: Inspeção com bases presentes
- **WHEN** o operador executa `fwbull geoip status`
- **THEN** o sistema exibe uma tabela detalhada contendo o código de cada país, quantidade de CIDRs, data do arquivo local e aviso caso algum país configurado no `fwbull.toml` esteja ausente no disco.

#### Scenario: Inspeção com diretório vazio ou não inicializado
- **WHEN** o operador executa `fwbull geoip status` em um ambiente sem bases baixadas
- **THEN** o sistema alerta que nenhuma base foi encontrada no caminho configurado e sugere a execução de `fwbull geoip update`.
