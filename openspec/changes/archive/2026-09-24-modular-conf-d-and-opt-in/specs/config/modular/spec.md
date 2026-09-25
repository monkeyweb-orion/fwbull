## Purpose

Gerencia o particionamento, carregamento ordenado e mesclagem profunda de arquivos de configuração modulares da pasta conf.d, aplicando o princípio de menor privilégio através do modelo de ativação estrita (opt-in).

## ADDED Requirements

### Requirement: Descoberta e carregamento ordenado da pasta conf.d
The system SHALL / O sistema DEVE descobrir automaticamente a pasta `conf.d/` adjacente ao arquivo de configuração principal ou no diretório de sistema (`/etc/fwbull/conf.d/`), ou utilizar o caminho fornecido via CLI/configuração, carregando todos os arquivos com extensão `.toml` em ordem lexicográfica (alfabética).

#### Scenario: Carregamento de múltiplos arquivos ordenados
- **WHEN** existem os arquivos `01-general.toml`, `10-ports.toml` e `20-lfd.toml` no diretório `conf.d/`
- **THEN** o sistema lê os arquivos estritamente na ordem alfabética (`01` -> `10` -> `20`), aplicando cada arquivo subsequente sobre o estado acumulado.

#### Scenario: Ignorar arquivos não suportados ou ocultos
- **WHEN** o diretório `conf.d/` contém arquivos como `.gitkeep`, `README.md`, `backup.toml.bak` ou subdiretórios
- **THEN** o sistema ignora esses arquivos e processa exclusivamente os arquivos que terminam com `.toml` e não começam com ponto (`.`).

#### Scenario: Configuração do diretório conf.d no arquivo principal
- **WHEN** o arquivo `fwbull.toml` define `[general] conf_dir = "/custom/conf.d"` e nenhuma flag CLI `--conf-dir` foi fornecida
- **THEN** o sistema descobre e carrega os fragmentos modulares a partir do caminho configurado em `[general].conf_dir`.

### Requirement: Arquivo base fwbull.toml opcional
The system SHALL / O sistema DEVE permitir a execução e inicialização completa do firewall mesmo na ausência do arquivo principal `fwbull.toml`, desde que o diretório `conf.d/` exista e contenha pelo menos um arquivo `.toml` válido.

#### Scenario: Inicialização em modo puramente modular
- **WHEN** o arquivo `fwbull.toml` não existe no sistema, mas o diretório `/etc/fwbull/conf.d/` contém fragmentos de configuração `.toml`
- **THEN** o sistema inicia a partir da configuração padrão vazia, aplica sucessivamente os fragmentos de `conf.d/` e valida o conjunto final sem emitir erro de ausência de arquivo base.

### Requirement: Mesclagem profunda (Deep Merge) com concatenação de vetores
The system SHALL / O sistema DEVE combinar fragmentos de configuração usando regras previsíveis: tabelas TOML são mescladas recursivamente, valores escalares do arquivo posterior sobrescrevem o anterior, e coleções/vetores são concatenados com deduplicação de portas e IPs.

#### Scenario: Concatenação de portas de entrada
- **WHEN** um arquivo define `[ports] tcp_in = [22, 80]` e um arquivo posterior define `[ports] tcp_in = [80, 443]`
- **THEN** o resultado consolidado contém a lista concatenada e deduplicada `tcp_in = [22, 80, 443]`.

#### Scenario: Acumulação de watchers customizados do LFD
- **WHEN** o arquivo `20-nginx.toml` define `[[lfd.watchers]]` com o watcher `nginx-access` e o arquivo `21-ssh.toml` define `[[lfd.watchers]]` com o watcher `sshd-alt`
- **THEN** a configuração consolidada do LFD contém ambos os watchers registrados.

#### Scenario: Sobrescrita de configurações escalares
- **WHEN** o arquivo base define `[general] testing_mode = true` e um arquivo posterior `99-prod.toml` define `[general] testing_mode = false`
- **THEN** o valor final de `testing_mode` na configuração é `false`.

### Requirement: Modelo de segurança com ativação estrita (Strict Opt-In)
The system SHALL / O sistema DEVE tratar qualquer subsistema ou recurso não declarado ou declarado sem a propriedade `enabled = true` como estritamente desativado (`enabled = false`), aplicando essa regra uniformemente a todos os 21 subsistemas do firewall, incluindo LFD, detecção de Portscan e suporte a Containers.

#### Scenario: Subsistema omitido da configuração
- **WHEN** a configuração consolidada não contém a seção `[lfd]` nem `[portscan]`
- **THEN** o firewall inicializa com `lfd.enabled = false` e `portscan.enabled = false`, não iniciando nenhuma thread ou regra desses subsistemas.

#### Scenario: Subsistema declarado sem enabled = true
- **WHEN** a configuração contém a seção `[lfd]` com `max_failures = 3`, mas omite a chave `enabled` (ou define `enabled = false`)
- **THEN** o firewall mantém o LFD desativado até que `enabled = true` seja explicitamente declarado.

#### Scenario: Subsistema ativado explicitamente
- **WHEN** a configuração declara `[lfd] enabled = true`
- **THEN** o firewall inicializa e ativa o motor de monitoramento de logs do LFD.

### Requirement: Criação do diretório conf.d na instalação e empacotamento
The system SHALL / O sistema DEVE garantir que o diretório de sistema `/etc/fwbull/conf.d/` seja criado com permissões restritas (0700) durante a execução do script de instalação (`install.sh`) e na instalação de pacotes nativos Debian (`.deb`), RPM (`.rpm`) e Arch Linux.

#### Scenario: Instalação limpa via script ou pacote
- **WHEN** o instalador ou pacote `.deb`, `.rpm` ou `PKGBUILD` é instalado em um sistema operacional Linux
- **THEN** o diretório `/etc/fwbull/conf.d/` é criado automaticamente com permissão restrita para o usuário root.

