## Context

Extensão do `fwbull` com o módulo LFD (Login Failure Daemon) para monitoramento ativo de logs de autenticação e proteção contra ataques de força bruta.

## Goals / Non-Goals

**Goals:**
- Monitoramento de logs em tempo real baseado em `tokio::io::AsyncBufReadExt` e pooling de arquivos leve.
- Conjunto de expressões regulares pré-compiladas em `RegexSet` para avaliação rápida em $< 1\mu s$ por linha.
- Estrutura de rastreamento de falhas em memória usando `HashMap<IpAddr, Vec<Instant>>` com limpeza periódica para manter consumo de RAM ínfimo (< 2MB para o tracker).
- Execução unificada no comando `fwbull daemon`.

**Non-Goals:**
- Suporte a logs de banco de dados SQL remoto ou syslog remoto (foco é proteção do host local).

## Decisions

### 1. Regex de Alta Performance
- **Decisão**: Usar `regex::RegexSet` para checagem de múltiplos padrões em uma única passagem de busca sobre cada linha de log.
- **Padrões Iniciais**: Falhas no OpenSSH (`sshd`).

### 2. Tail de Arquivos sem Dependência de C
- **Decisão**: Implementar tail assíncrono em Rust puro utilizando `tokio::fs::File`, gravando a posição atual (`offset`) e verificando tamanho (`metadata().len()`) ou substituição de inode a cada intervalo ou evento.

## Risks / Trade-offs

- **[Inexistência de arquivo de log no host (ex: Debian vs RHEL)]** → **Mitigação**: O LFD busca caminhos comuns (`/var/log/auth.log`, `/var/log/secure`) e, se nenhum existir, registra um aviso amigável sem quebrar o processo do firewall.
