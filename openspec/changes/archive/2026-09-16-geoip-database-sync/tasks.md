## 1. Configuração e Motor de Sincronização

- [x] 1.1 Estender `GeoIpConfig` em `src/config/mod.rs` com `auto_update`, `update_interval_days`, `source_url_v4`, `source_url_v6` e método para listar países únicos configurados
- [x] 1.2 Implementar o cliente de download assíncrono `GeoIpSyncer` em `src/firewall/geoip.rs` com validação de CIDRs e escrita atômica via arquivo temporário
- [x] 1.3 Implementar funções de inspeção de metadados e integridade da base local (`inspect_dir`) em `src/firewall/geoip.rs`

## 2. Recarga Atômica no Kernel (nftables)

- [x] 2.1 Implementar gerador de transação atômica de conjuntos GeoIP (`flush set` + `add element`) no `RulesetBuilder`
- [x] 2.2 Adicionar método no `FirewallBackend` para aplicar a transação de conjuntos sem recriar chains ou derrubar conexões ativas

## 3. Interface de Linha de Comando (CLI)

- [x] 3.1 Criar módulo `src/cli/geoip.rs` e plugar os subcomandos `fwbull geoip update` e `fwbull geoip status` na CLI principal
- [x] 3.2 Suportar flag `--reload` no subcomando `fwbull geoip update` para atualizar o kernel imediatamente após o download
- [x] 3.3 Implementar renderização amigável de status com contagem de CIDRs, data do arquivo e alertas de países faltantes

## 4. Integração no Daemon

- [x] 4.1 Adicionar auto-provisionamento na inicialização do daemon quando `geoip.enabled = true` e o diretório de dados estiver vazio
- [x] 4.2 Implementar agendador assíncrono em background no daemon para atualizações periódicas baseadas em `update_interval_days`

## 5. Testes de Atualização e Validação

- [x] 5.1 Criar testes unitários para `GeoIpSyncer` validando escrita atômica, descarte de payloads inválidos e retenção de arquivos anteriores
- [x] 5.2 Criar suíte de testes de integração `tests/geoip_sync_integration.rs` com servidor HTTP mock simulando o ciclo completo de atualização de arquivos `.zone` em disco
- [x] 5.3 Implementar testes de atualização progressiva validando modificação de subredes, atualização física de arquivos e recarregamento pelo `GeoIpDatabase`
- [x] 5.4 Implementar testes de resiliência sob erro HTTP e payload corrompido, assegurando preservação das bases anteriores em disco
- [x] 5.5 Criar testes para os subcomandos CLI `geoip update` e `geoip status`
- [x] 5.6 Executar validação de conformidade com `openspec validate geoip-database-sync --strict`
