## Context

O `fwbull` já conta com suporte nativo a regras baseadas em GeoIP (`src/firewall/geoip.rs` e `src/firewall/ruleset.rs`), onde faixas CIDR são compiladas diretamente em conjuntos de intervalo do `nftables` (`type ipv4_addr; flags interval;`). No entanto, a aplicação pressupõe que os arquivos de zona (`<cc>.zone`) já residam em `/var/lib/fwbull/geoip`.

Como o projeto já integra `reqwest` e `tokio` para threat intelligence (AbuseIPDB) e webhooks de notificação, podemos reutilizar essa pilha assíncrona para implementar um motor de sincronização leve, autônomo e sem dependências de pacotes externos.

## Goals / Non-Goals

**Goals:**
- Sincronização automatizada e direcionada: baixar apenas os países especificados em `cc_deny`, `cc_allow` e `cc_allow_ports`.
- Operação com zero atrito (Zero-Friction): usar fontes públicas e abertas (IPdeny por padrão) sem exigir cadastro, chaves ou tokens.
- Persistência à prova de falhas: validação estrita de CIDRs na memória antes de escrever em disco via substituição atômica (`.tmp` -> `rename`).
- Recarga a quente atômica: atualizar os conjuntos do `nftables` em tempo real sem derrubar conexões ou reiniciar o firewall.
- Subcomandos de gerenciamento operacional: `fwbull geoip update` e `fwbull geoip status`.
- Agendamento autônomo no daemon (`auto_update = true`) e sincronização inicial se a base estiver ausente.
- Suíte de testes automatizados com servidor HTTP mock para simular downloads, atualizações de arquivos de zona em disco e retenção de versões anteriores sob falhas.

**Non-Goals:**
- Parser de binários `.mmdb` nesta fase (será considerado em ciclo futuro de melhoria de observabilidade para o `fwbulltop`).
- Servidor proxy de cache interno de GeoIP distribuído entre nós de cluster (a sincronização opera localmente em cada nó ou via espelho HTTP corporativo).

## Decisions

### 1. Estratégia de Provedor e URLs Configuráveis
- **Decisão**: Utilizar como provedor padrão as zonas públicas do IPdeny:
  - IPv4: `https://www.ipdeny.com/ipblocks/data/countries/{cc}.zone`
  - IPv6: `https://www.ipdeny.com/ipv6/ipaddresses/blocks/{cc}.zone`
  Permitir customização no `fwbull.toml` via `source_url_v4` e `source_url_v6` para suportar espelhos locais em redes fechadas/corporativas.
- **Alternativas consideradas**:
  - *MaxMind GeoLite2*: Exigiria `license_key` obrigatória, quebrando a experiência inicial plug-and-play.
  - *DB-IP CSV Completo*: Exige baixar arquivos de mais de 100MB e parsear o mundo inteiro, mesmo que o usuário só queira bloquear 2 países.

### 2. Download Direcionado (Targeted) sob Demanda
- **Decisão**: Extrair o conjunto único de códigos ISO configurados em `cc_deny`, `cc_allow` e `cc_allow_ports` (ex: `["CN", "RU", "BR"]`) e baixar apenas esses arquivos.
- **Rationale**: Reduz drasticamente o consumo de banda, o tempo de inicialização e o armazenamento em disco. Baixar 3 países leva menos de 1 segundo e consome poucos kilobytes, enquanto 240 países levariam centenas de requisições.

### 3. Validação em Memória e Escrita Atômica
- **Decisão**: Ao receber o payload HTTP:
  1. Validar cada linha com `IpNet::from_str`. Se houver linhas com formato inválido ou payload HTML de erro (ex: 404/Cloudflare), abortar a atualização daquele país.
  2. Escrever em `<cc>.zone.tmp`.
  3. Fazer `fs::rename("<cc>.zone.tmp", "<cc>.zone")`.
- **Rationale**: Garante que o `fwbull` nunca lerá arquivos incompletos se o processo for interrompido ou a conexão cair no meio do download. Se o download falhar, a base anterior continua intacta.

### 4. Recarga Atômica no Kernel via Transação nftables
- **Decisão**: Ao invés de reiniciar o serviço ou reescrever a tabela inteira, o `fwbull` gera um script de transação de conjuntos:
  ```nftables
  flush set inet fwbull cc_deny_ipv4
  add element inet fwbull cc_deny_ipv4 { 1.0.1.0/24, ... }
  ```
  E executa com `backend.apply_ruleset()`.
- **Rationale**: `nftables` processa transações de forma atômica no kernel. Nenhuma conexão ativa é reiniciada ou perde estado durante a atualização.

### 5. Agendador em Background no Daemon
- **Decisão**: Integrar uma tarefa `tokio::spawn` no daemon que roda a cada `update_interval_days` (padrão: 7 dias) se `auto_update = true`.
- **Rationale**: Manutenção contínua sem necessidade de configurar cron jobs ou timers adicionais no sistema operacional.

### 6. Estratégia de Testes de Atualização de Arquivos GeoIP
- **Decisão**: Criar uma suíte de testes de integração (`tests/geoip_sync_integration.rs`) utilizando um servidor HTTP simulado em `localhost` (ou mock via `wiremock` / `tokio::net::TcpListener`).
  - **Fluxo de Teste**:
    1. O teste aponta `source_url_v4` para o servidor mock local e `db_path` para um diretório temporário (`tempfile::TempDir`).
    2. Realiza o download inicial (ex: `BR.zone` com 2 subredes).
    3. Verifica no disco se o arquivo foi criado e se o `GeoIpDatabase::load_from_dir` carrega exatamente os 2 CIDRs.
    4. O servidor mock altera os dados de `BR.zone` para 4 subredes.
    5. O teste dispara a atualização (`GeoIpSyncer::sync`) e asserta que o arquivo físico foi sobrescrito atomicamente, com timestamp atualizado e que o novo conteúdo reflete as 4 subredes.
    6. O servidor mock simula erro 500 ou HTML inválido; o teste verifica que o arquivo com 4 subredes foi preservado intacto.

## Risks / Trade-offs

- **[Risk] Indisponibilidade temporária do provedor IPdeny** → *Mitigation*: O sistema mantém os arquivos locais existentes em caso de erro HTTP e emite aviso (`warn!`), sem interromper a operação do firewall. Além disso, as URLs são configuráveis no `fwbull.toml`.
- **[Risk] Múltiplos países gerando muitas conexões simultâneas** → *Mitigation*: Limitar a concorrência assíncrona (ex: chunks de até 5 requisições simultâneas via `tokio::sync::Semaphore`) com timeout estrito de 15s por requisição.
- **[Risk] Primeiro boot sem conexão à Internet** → *Mitigation*: Se a sincronização inicial falhar, o daemon apenas loga um aviso e continua a inicialização sem travar o sistema.
