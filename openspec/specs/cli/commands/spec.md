## Purpose

Interface de linha de comando para operadores e daemons gerenciarem o ciclo de vida do firewall, modificarem regras, gerarem autocompletions e importarem configurações legadas.

## Requirements

### Requirement: Comandos de controle de ciclo de vida
The system SHALL / O sistema DEVE fornecer comandos claros para iniciar (`start`), parar (`stop`), reiniciar (`restart`), verificar o estado detalhado (`status`) e auditar serviços/portas (`audit` / `check-ports`).

#### Scenario: Consulta de status
- **WHEN** o usuário executa `fwbull status` (ou a flag `-s`/`--status`, ou executa `fwbull` sem subcomando)
- **THEN** o sistema exibe um relatório estruturado e categorizado cobrindo todos os módulos do firewall divididos em 5 grupos operacionais: Core Engine & Kernel (tabela carregada, testing mode, SYN flood, connlimit, portflood), Threat Defense & Reputation (LFD, Portscan, Threat Intel, AbuseIPDB, GeoIP, DynDNS), Host & Process Integrity (Real-Time ProcMon cn_proc, Process Watchdog PT, Dirwatch), Mesh, Access & Microservices (Cluster Mesh, Port Knocking, Containers, Messenger), e Management, APIs & Telemetry (Admin API, Prometheus Metrics, Cloudflare Edge WAF, Notificações, Sockets IPC).

#### Scenario: Execução de auditoria de portas
- **WHEN** o usuário executa `fwbull audit`
- **THEN** o sistema exibe uma tabela detalhada com todos os processos, portas em escuta, IPs de bind e status de cobertura pelo firewall.

### Requirement: Comandos de manipulação rápida de IPs
O sistema DEVE prover opções de linha de comando para adicionar ou remover IPs nas listas de permissão, bloqueio permanente e bloqueio temporário com anotação de comentário/motivo.

#### Scenario: Bloqueio permanente de IP via CLI
- **WHEN** o usuário executa `fwbull --deny 192.0.2.1 "Tentativa de ataque"`
- **THEN** o IP 192.0.2.1 é adicionado ao set de bloqueio do nftables e persistido na lista de negação com o comentário fornecido.

#### Scenario: Bloqueio temporário de IP via CLI
- **WHEN** o usuário executa `fwbull --temp-deny 198.51.100.2 3600 "Brute force detectado"`
- **THEN** o IP é adicionado ao set temporário com expiração de 3600 segundos.

### Requirement: Subcomando de geração de completions
O sistema DEVE fornecer o subcomando `fwbull completions <shell>` que emite o script de autocompletion para stdout compatível com o shell especificado (`bash`, `zsh`, `fish`, `powershell`, `elvish`).

#### Scenario: Geração de script para Bash
- **WHEN** o usuário executa `fwbull completions bash`
- **THEN** o sistema gera na saída padrão o script completo de autocompletion com suporte a todos os subcomandos, opções curtas e longas.

### Requirement: Subcomando de importação do CSF
O sistema DEVE fornecer o subcomando `fwbull import-csf <caminho_csf_conf>` com opções de visualização (`--dry-run`), arquivo de saída (`-o / --output`) e inclusão de listas de IP (`--include-lists`).

#### Scenario: Importação em modo dry-run
- **WHEN** o usuário executa `fwbull import-csf /etc/csf/csf.conf --dry-run`
- **THEN** o sistema analisa a configuração do CSF, exibe um relatório com portas mapeadas, parâmetros de LFD convertidos, avisos de opções não suportadas e o preview do `fwbull.toml` gerado sem sobrescrever arquivos.

### Requirement: Binário dedicado de monitoramento visual interativo no terminal (fwbulltop)
The system SHALL provide the dedicated `fwbulltop` binary offering an interactive real-time terminal dashboard displaying packet throughput sparklines, recent ban records with GeoIP country codes, top targeted ports, engine shield module statuses (including LFD, Portscan, SYN Flood, Cluster, and Process Monitor), a live packet and process stream inspector, and live daemon resource metrics (CPU%, RAM RSS, uptime), keeping the core `fwbull` binary minimal and ultralight.

#### Scenario: Execução do painel TUI interativo
- **WHEN** o administrador executa `fwbulltop` (com flag opcional `-c /path/to/fwbull.toml`)
- **THEN** o terminal entra em modo de tela cheia (alternate screen) e renderiza em tempo real as métricas de tráfego, bans ativos, status dos escudos do motor (incluindo `Process Monitor`) e uso de recursos com taxa de atualização configurável.

#### Scenario: Visualização do status do Process Monitor nos Engine Shields
- **WHEN** o painel TUI renderiza o card de módulos "Engine Shields"
- **THEN** o sistema exibe o status do `Process Monitor` como `ENABLED (<action>)` (com ação configurada, ex: `kill`, `log`, `alert`) se ativado, ou `DISABLED` se desativado.

#### Scenario: Alternância entre visualização de bans de rede e anomalias de processos
- **WHEN** o usuário pressiona `Tab` ou `p` durante a execução do `fwbulltop`
- **THEN** o painel alterna a tabela central entre o registro de bloqueios de rede (`Active Ban & Threat Registry`) e os eventos/anomalias de processos interceptados (`Process Anomalies & Interceptions`).

#### Scenario: Inspeção e streaming de pacotes no modo Live Packet Stream
- **WHEN** o usuário alterna para o modo de visualização `Live Packet Stream` (`Tab` ou tecla `s`)
- **THEN** o sistema exibe uma tabela contendo timestamp, interface de rede, direção (`IN`/`OUT`), endpoints de origem e destino (`IP:Port`), protocolo, processo/PID associado e ação tomada (`ACCEPT`/`DROP`), mantidos em buffer circular com tamanho fixo para consumo controlado de memória.

#### Scenario: Interação e encerramento do painel TUI
- **WHEN** o usuário pressiona a tecla `q` ou `Esc` no painel TUI
- **THEN** a interface encerra graciosamente e restaura o estado anterior do terminal sem corrupção de cursor.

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

### Requirement: Subcomando de gerenciamento e inspeção de Threat Intelligence (fwbull threat)
The system SHALL / O sistema DEVE fornecer o grupo de subcomandos `fwbull threat` com as operações `status` e `sync` para inspeção e controle manual das listas de IPs maliciosos.

#### Scenario: Consulta de estado do threat intelligence
- **WHEN** o operador executa `fwbull threat status`
- **THEN** o sistema exibe o status operacional do subsistema (habilitado/desabilitado), feeds ativos, contagem de subnets IPv4/IPv6 ativas no kernel, data/hora do último sync e caminho/tamanho do cache local.

#### Scenario: Sincronização manual forçada via CLI
- **WHEN** o operador executa `fwbull threat sync`
- **THEN** o sistema dispara o download imediato dos feeds configurados, atualiza os sets do nftables e o cache em disco, e exibe o resumo de subnets atualizadas no terminal.

### Requirement: Subcomando de inspeção de regras e tabela nftables (fwbull ruleset)
The system SHALL / O sistema DEVE fornecer o subcomando `fwbull ruleset` (com aliases `rules` e `show`) para exibir a tabela nftables ativa no kernel, com suporte a saída em texto legível ou JSON, e filtro por chain.

#### Scenario: Visualização da tabela ativa completa
- **WHEN** o operador executa `fwbull ruleset`
- **THEN** o sistema consulta o backend do nftables e exibe a tabela completa carregada no kernel com todas as chains, regras e sets ativos.

#### Scenario: Visualização em formato JSON
- **WHEN** o operador executa `fwbull ruleset --json`
- **THEN** o sistema emite o JSON estruturado nativo do nftables correspondente à tabela do firewall.

#### Scenario: Filtragem por chain específica
- **WHEN** o operador executa `fwbull ruleset --chain input`
- **THEN** o sistema exibe apenas as regras associadas à chain especificada.

#### Scenario: Consulta de tabela inativa
- **WHEN** o operador executa `fwbull ruleset` mas o firewall não está ativo no kernel
- **THEN** o sistema retorna uma mensagem informando que a tabela não foi encontrada e sugere iniciar o firewall via `fwbull start`.

### Requirement: Subcomando de gerenciamento Cloudflare
O sistema DEVE / The system SHALL fornecer o subcomando `fwbull cloudflare` com ações de verificação de status (`status`), teste de credenciais e conectividade (`test`), listagem de regras ativas na borda (`list-rules`) e purga de regras criadas pelo fwbull (`purge`).

#### Scenario: Consulta de status da integração Cloudflare
- **WHEN** o operador executa `fwbull cloudflare status`
- **THEN** o sistema exibe o status de ativação, o modo configurado, as contas e zonas cadastradas e o total de regras persistidas no estado local.

#### Scenario: Teste de conectividade e permissões da API Cloudflare
- **WHEN** o operador executa `fwbull cloudflare test`
- **THEN** o sistema valida o token contra a API da Cloudflare e relata se as permissões de Firewall nas zonas/conta estão operacionais.

#### Scenario: Purga emergencial de regras da borda
- **WHEN** o operador executa `fwbull cloudflare purge` com confirmação
- **THEN** o sistema envia requisições de deleção para todos os `rule_id`s registrados no arquivo de estado local e limpa o estado.

### Requirement: Suporte ao argumento de diretório de configuração modular (--conf-dir)
The system SHALL / O sistema DEVE aceitar a opção de linha de comando `--conf-dir <DIR>` (ou `-d <DIR>`) para permitir que operadores apontem manualmente para um diretório de configurações modulares customizado, aplicando seus arquivos `.toml` sobre a configuração base ou iniciando de forma modular.

#### Scenario: Execução com caminho customizado de conf.d
- **WHEN** o usuário executa `fwbull --conf-dir /etc/fwbull/production.d/ start`
- **THEN** o daemon processa os fragmentos `.toml` localizados em `/etc/fwbull/production.d/` ao carregar a configuração do firewall.

#### Scenario: Visualização do diretório conf.d no relatório de status
- **WHEN** o usuário executa `fwbull status`
- **THEN** o relatório de status exibe o status de carregamento da configuração, incluindo os caminhos resolvidos para o arquivo base e para a pasta `conf.d/` (e a quantidade de fragmentos modulares carregados).

### Requirement: Subcomando de relatórios no CLI principal (`report`)
The system SHALL provide the `fwbull report` subcommand as an integrated convenience wrapper delegating arguments and actions directly to the `fwbull-report` engine, allowing operators to preview, test, send, and check the status of reports without switching commands.

#### Scenario: Execução de prévia via CLI principal
- **WHEN** o operador executa `fwbull report preview --period daily`
- **THEN** o sistema executa a rotina de pré-visualização de relatório delegando para o motor de relatórios e exibindo o resumo formatado no terminal.

#### Scenario: Teste de e-mail via CLI principal
- **WHEN** o operador executa `fwbull report test-email --to admin@empresa.com`
- **THEN** o sistema dispara o fluxo de diagnóstico e envio de teste de e-mail com feedback visual no terminal.

### Requirement: Binário dedicado de relatórios do firewall (fwbull-report)
The system SHALL provide the dedicated `fwbull-report` binary offering a standalone CLI interface for report generation, template rendering, and delivery dispatching, decoupling email generation and network transmission from the core packet-filtering firewall process.

#### Scenario: Invocação direta do binário dedicado
- **WHEN** o administrador ou um script do sistema executa `/usr/sbin/fwbull-report status`
- **THEN** o comando executa de forma autônoma sem interferir na operação do daemon `fwbull`.


