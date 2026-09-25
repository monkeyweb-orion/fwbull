## ADDED Requirements

### Requirement: Suporte ao argumento de diretório de configuração modular (--conf-dir)
The system SHALL / O sistema DEVE aceitar a opção de linha de comando `--conf-dir <DIR>` (ou `-d <DIR>`) para permitir que operadores apontem manualmente para um diretório de configurações modulares customizado, aplicando seus arquivos `.toml` sobre a configuração base ou iniciando de forma modular.

#### Scenario: Execução com caminho customizado de conf.d
- **WHEN** o usuário executa `fwbull --conf-dir /etc/fwbull/production.d/ start`
- **THEN** o daemon processa os fragmentos `.toml` localizados em `/etc/fwbull/production.d/` ao carregar a configuração do firewall.

#### Scenario: Visualização do diretório conf.d no relatório de status
- **WHEN** o usuário executa `fwbull status`
- **THEN** o relatório de status exibe o status de carregamento da configuração, incluindo os caminhos resolvidos para o arquivo base e para a pasta `conf.d/` (e a quantidade de fragmentos modulares carregados).
