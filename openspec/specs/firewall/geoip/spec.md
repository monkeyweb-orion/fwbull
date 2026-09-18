## Purpose

Permite a filtragem e bloqueio de tráfego de rede com base no país de origem dos endereços IP (GeoIP).

## Requirements

### Requirement: Bloqueio e permissão de países por código ISO
The system SHALL / O firewall DEVE suportar listas de países bloqueados (`cc_deny`) e permitidos (`cc_allow`) por código ISO 3166-1 alpha-2, carregando as faixas CIDR correspondentes em sets otimizados do firewall para descarte imediato de conexões originadas de países proibidos.

#### Scenario: Bloqueio de pacotes de país na lista cc_deny
- **WHEN** um pacote com IP de origem pertencente a um país listado em `cc_deny` (ex: `CN`, `RU`) chega ao firewall
- **THEN** o firewall descarta o pacote através do set `cc_deny_ipv4` ou `cc_deny_ipv6` antes da avaliação das portas permitidas.

### Requirement: Restrição geográfica de portas específicas
The system SHALL / O firewall DEVE permitir restringir portas de serviço específicas (`cc_allow_ports`) para que apenas conexões originadas de países explicitamente autorizados consigam acessar essas portas.

#### Scenario: Acesso SSH restrito por país
- **WHEN** a configuração define `cc_allow_ports` com a porta 22 restrita ao país `BR`
- **THEN** conexões na porta 22 TCP são aceitas apenas se o IP de origem pertencer ao Brasil, sendo descartadas para os demais países.

### Requirement: Sincronização remota automatizada de zonas de países
The system SHALL / O subsistema GeoIP DEVE suportar a sincronização remota de arquivos de zona de países a partir de endpoints HTTPS públicos e configuráveis, baixando e atualizando exclusivamente os códigos de países declarados na configuração ativa (`cc_deny`, `cc_allow` e `cc_allow_ports`).

#### Scenario: Download sob demanda dos países configurados
- **WHEN** a rotina de sincronização de GeoIP é invocada
- **THEN** o sistema realiza download apenas dos arquivos de zona correspondentes aos países ativos no `fwbull.toml`, salvando-os no diretório configurado (`db_path`).

#### Scenario: Tratamento de indisponibilidade de rede ou falha de download
- **WHEN** uma requisição de download para um país falha por timeout ou erro HTTP 5xx
- **THEN** o sistema registra aviso em log, preserva as bases locais previamente existentes daquele país e não corrompe os arquivos em disco.

### Requirement: Persistência atômica e validação de integridade de CIDRs
The system SHALL / O sistema DEVE validar o formato dos blocos CIDR recebidos antes de persistir em disco, escrevendo os arquivos temporários e executando uma operação atômica de substituição (`rename`) para garantir que leituras concorrentes nunca encontrem arquivos parciais.

#### Scenario: Validação e escrita atômica de arquivo de zona
- **WHEN** o conteúdo de uma zona de país é baixado da rede
- **THEN** o sistema valida que cada linha contém um bloco CIDR IPv4 ou IPv6 válido, grava em arquivo temporário `.tmp` e substitui o arquivo de destino de forma atômica no sistema de arquivos.

### Requirement: Recarga a quente de sets GeoIP no nftables
The system SHALL / Após a sincronização bem-sucedida das zonas de países, o sistema DEVE permitir a recarga a quente dos conjuntos `cc_deny_ipv4`, `cc_deny_ipv6` e `cc_port_*` no kernel Linux sem interrupção de conexões ativas e sem necessidade de reiniciar o daemon.

#### Scenario: Recarregamento atômico de conjuntos GeoIP
- **WHEN** novas zonas de países são baixadas com o firewall ativo
- **THEN** o sistema recompila os elementos dos sets GeoIP e aplica a transação atômica no `nftables`, atualizando as regras em memória do kernel imediatamente.

### Requirement: Auto-sincronização no daemon e verificação inicial
The system SHALL / O daemon do `fwbull` DEVE verificar na inicialização se o GeoIP está habilitado e, caso o diretório de bases esteja vazio ou ausente, realizar a sincronização inicial automaticamente antes de aplicar as regras do firewall. Adicionalmente, quando `auto_update` estiver habilitado, o daemon DEVE agendar atualizações periódicas no intervalo configurado.

#### Scenario: Inicialização com base ausente
- **WHEN** o daemon inicia com `geoip.enabled = true` e o diretório de dados não contém arquivos de zona
- **THEN** o daemon executa a sincronização inicial das zonas configuradas antes de compilar o ruleset do firewall.

#### Scenario: Execução de atualização periódica
- **WHEN** o temporizador configurado em `update_interval_days` expira durante a execução do daemon
- **THEN** o daemon dispara a sincronização assíncrona em background e aplica os novos elementos nos sets sem bloquear o processamento de pacotes.

### Requirement: Validação de ciclo completo de atualização de arquivos de zona
The system SHALL / O sistema DEVE ser testável ponta a ponta através de suíte automatizada que simule o ciclo de vida completo de atualização de arquivos `.zone` em disco, garantindo modificação efetiva do conteúdo e reflexo nas estruturas em memória.

#### Scenario: Atualização progressiva de arquivo existente com novas faixas
- **WHEN** um teste de integração executa o ciclo de sincronização com uma nova lista de CIDRs para um país já existente
- **THEN** o arquivo de zona no disco é atualizado com as novas subredes, o timestamp de modificação é renovado e o `GeoIpDatabase` reflete imediatamente as novas faixas.

#### Scenario: Tentativa de atualização com payload malformado mantendo versão anterior
- **WHEN** o servidor remoto emite conteúdo inválido (ex: payload HTML ou CIDRs corrompidos)
- **THEN** o teste verifica que o arquivo de zona pré-existente no disco permanece inalterado e os dados legítimos não são perdidos.
