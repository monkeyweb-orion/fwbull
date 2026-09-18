# Plano Mestre de Testes e Homologação (QA Master Test Plan) — fwbull

Este documento detalha o checklist operacional, os procedimentos de execução, os payloads de teste e os critérios de aceitação para homologação completa do **fwbull** em ambientes de produção.

---

## Estrutura Geral das Fases de Homologação

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                    CRONOGRAMA DE FASES DE HOMOLOGAÇÃO                       │
├─────────────────────────────────────────────────────────────────────────────┤
│  FASE 1: Fundações & Kernel Engine (nftables, Sets, Regras Básicas)         │
│     ▼                                                                       │
│  FASE 2: Detecção Reativa & LFD (Logs, Brute-Force, DoS, Portscan)          │
│     ▼                                                                       │
│  FASE 3: Auditoria do Host & Hardening (Procfs, Dirwatch, Port Knocking)    │
│     ▼                                                                       │
│  FASE 4: Inteligência Externa & Cluster Mesh (Feeds, AbuseIPDB, CF, P2P)    │
│     ▼                                                                       │
│  FASE 5: Gestão, API & Observabilidade (CLI, REST API, Prometheus, Alertas) │
│     ▼                                                                       │
│  FASE 6: Empacotamento, Resiliência & Stress Test (Docker Lab, Carga)       │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 🔹 FASE 1: Fundações e Motor do Firewall (Kernel & `nftables`)

### Objetivos
Validar atomicidade, integridade das tabelas do kernel, políticas padrão e gerenciamento de conjuntos de IPs em memória.

### Itens de Verificação

#### 1.1 Inicialização e Criação do Ruleset
- **Comando / Ação:** Iniciar o daemon `fwbull start` ou `systemctl start fwbull`.
- **Verificação no Kernel:**
  ```bash
  nft list table inet fwbull
  ```
- **Critério de Sucesso:**
  - Tabela `inet fwbull` criada com cadeias `input`, `forward`, `output`.
  - Cadeia `input` com política padrão `drop`.
  - Tráfego `lo` (loopback) e conexões estabelecidas (`ct state { established, related } accept`) permitidos.

#### 1.2 Regras de Portas e Serviços
- **Comando / Ação:** Declarar portas TCP `22, 80, 443` e UDP `53` em `fwbull.toml`.
- **Teste de Rede de Entrada:**
  ```bash
  curl -s --connect-timeout 2 http://<IP>:80     # Esperado: Sucesso
  curl -s --connect-timeout 2 http://<IP>:8080   # Esperado: Timeout / DROP
  ```
- **Teste de Bloqueio de Saída e Filtragem Outbound:**
  ```bash
  # Configurar tcp_deny_out = [80, 443] e recarregar
  curl -s --connect-timeout 2 http://google.com  # Esperado: Timeout / DROP
  ```


#### 1.3 Gerenciamento de IP Sets Dinâmicos
- **Comandos:**
  ```bash
  fwbull ban 198.51.100.50 --comment "Teste manual"
  fwbull allow 203.0.113.10 --comment "IP Confiável"
  ```
- **Verificação no Kernel:**
  ```bash
  nft list set inet fwbull deny_ipv4 | grep 198.51.100.50
  nft list set inet fwbull allow_ipv4 | grep 203.0.113.10
  ```
- **Comando de Remoção:**
  ```bash
  fwbull unban 198.51.100.50
  ```

#### 1.4 Port-Specific Bans
- **Comando:**
  ```bash
  fwbull ban 198.51.100.77 --port 22 --proto tcp
  ```
- **Verificação:** Conexões SSH descartadas (`DROP`), enquanto requisições HTTP (porta 80) continuam respondendo.

#### 1.5 GeoIP Country Filtering
- **Comando:** Configurar `country_deny = ["CN", "RU"]` ou `country_allow = ["BR"]`.
- **Verificação no Kernel:**
  ```bash
  nft list set inet fwbull cc_deny_ipv4
  ```
- **Critério de Sucesso:** Subnets do país carregadas sem travamento do parser.

---

## 🔹 FASE 2: Detecção Reativa e Proteção Local (LFD & DoS)

### Objetivos
Validar leitura contínua de logs, regex parsers, janelas deslizantes, bloqueio por força bruta, mitigação de DoS e detecção de varreduras.

### Itens de Verificação

#### 2.1 Ingestão e Regex Parsers
- **Teste SSH Brute-Force:**
  ```bash
  for i in {1..5}; do
    sshpass -p "wrong" ssh -o StrictHostKeyChecking=no root@<IP> echo 1 || true
    sleep 0.5
  done
  ```
- **Verificação:** Log do fwbull exibe `[LFD] SSH authentication failure detected from <IP>`.

#### 2.2 Janela Deslizante (Trigger Window) & Ignore List
- **Cenário 1 (Ataque real):** 5 tentativas em 10 segundos $\rightarrow$ Disparo imediato de ban temporário.
- **Cenário 2 (Tentativas lentas):** 2 tentativas a cada 1 hora $\rightarrow$ Não atinge trigger.
- **Cenário 3 (Ignore List):** Inserir `192.168.1.50` em `ignore.list` $\rightarrow$ Disparar 20 falhas $\rightarrow$ Zero bans aplicados.

#### 2.3 Política de Escalonamento de Punições
- **Cenário:**
  1. 1ª Infração: Ban temporário de 300 segundos.
  2. Expiração: Ban removido automaticamente.
  3. 2ª Infração dentro de 24h: Ban temporário de 3600 segundos (tempo dobrado/escalonado).
  4. 3ª Infração: Promovido para Ban Permanente (`deny_ipv4`).

#### 2.4 Detecção de Port Scan
- **Comando (Host Atacante):**
  ```bash
  nmap -sS -p 1-1000 -T4 <IP_ALVO>
  ```
- **Critério de Sucesso:**
  - O motor de portscan detecta taxa de pacotes SYN em portas fechadas acima do limiar.
  - O IP atacante é banido antes de concluir a varredura.

#### 2.5 Mitigação de DoS / Rate-Limiting
- **Simulação de SYN Flood:**
  ```bash
  hping3 -S -p 80 --flood --rand-source <IP_ALVO>
  ```
- **Critério de Sucesso:** CPU do servidor permanece responsiva; conexões legítimas continuam sendo atendidas após o limiar de burst.

---

## 🔹 FASE 3: Auditoria do Sistema Operacional e Acesso Avançado

### Objetivos
Garantir detecção de anomalias no sistema de arquivos, processos em memória e portas não mapeadas.

### Itens de Verificação

#### 3.1 Inspeção de Portas (Port Inspection)
- **Ação:** Iniciar listener temporário: `nc -lvp 9999 &`
- **Comando:** `fwbull audit`
- **Verificação:** fwbull lista porta `9999/tcp` como *Unrecognized / Unconfigured listening port* e sugere ação de remediação.

#### 3.2 Process Watchdog (Procfs Scanner)
- **Cenário 1 (Executável Deletado):**
  ```bash
  cp /bin/sleep /tmp/stealth_proc && /tmp/stealth_proc 300 &
  rm /tmp/stealth_proc
  ```
- **Verificação:** fwbull detecta `/proc/<pid>/exe -> /tmp/stealth_proc (deleted)` e sinaliza alerta de segurança.

#### 3.3 Directory Integrity Watcher (Dirwatch)
- **Ação:** Criar script ou binário ELF em diretório volátil:
  ```bash
  echo '<?php system($_GET["cmd"]); ?>' > /tmp/webshell.php
  chmod 755 /tmp/webshell.php
  ```
- **Verificação:** `inotify` intercepta a criação e executa ação de quarentena (`chmod 0000 /tmp/webshell.php`).

#### 3.4 Port Knocking Authenticator
- **Cenário:** Porta 2222 fechada por padrão.
- **Sequência de Batidas:**
  ```bash
  nc -z -w1 <IP> 7001
  nc -z -w1 <IP> 7002
  nc -z -w1 <IP> 7003
  ```
- **Verificação:** Regra dinâmica abre porta 2222 exclusivamente para o IP de origem por 60 segundos.

---

## 🔹 FASE 4: Inteligência contra Ameaças e Cluster Mesh

### Objetivos
Validar integração de feeds de reputação externos, reporte de abusos, sincronização com Cloudflare e malha distribuída P2P.

### Itens de Verificação

#### 4.1 Threat Feeds Dinâmicos
- **Configuração:** `threat_intel.feeds` com listas como Spamhaus DROP ou FireHOL nível 1.
- **Ação:** Forçar atualização de feeds (`fwbull update-feeds` ou ciclo do daemon).
- **Verificação:**
  - Download HTTP/HTTPS assíncrono concluído com sucesso.
  - Subnets mescladas no set `threat_intel_ipv4`.
  - IPs listados no feed têm pacotes descartados na entrada.

#### 4.2 Integração AbuseIPDB
- **Ação:**
  1. Consulta de score ao detectar IP suspeito.
  2. Envio de payload de reporte ao banir por ataque comprovado (brute-force/portscan).
- **Verificação:** Resposta da API `200 OK` e log de reporte registrado.

#### 4.3 Sincronização Cloudflare Edge WAF
- **Ação:** Banir IP no fwbull com `cloudflare_sync = true`.
- **Verificação:** API da Cloudflare recebe `POST /zones/<zone_id>/firewall/access_rules/rules` e IP é bloqueado na CDN/Edge.

#### 4.4 Cluster Mesh P2P
- **Topologia:** Nó 1 (10.0.0.1) e Nó 2 (10.0.0.2).
- **Ação:** Aplicar ban no Nó 1.
- **Verificação:** Pacote UDP assinado via HMAC é enviado para o Nó 2; Nó 2 insere o IP no set do kernel em menos de 100ms.

---

## 🔹 FASE 5: Operação, Gestão, API & Observabilidade

### Objetivos
Homologar a experiência de administração do operador, automações DevOps e integração com ferramentas de monitoramento.

### Itens de Verificação

#### 5.1 CLI e Shell Completions
- **Comandos:**
  ```bash
  fwbull status --json
  fwbull list bans
  fwbull list whitelist
  ```
- **Completions:** Pressionar `<TAB>` após `fwbull ban ` no Bash, Zsh e Fish deve autocompletar flags (`--port`, `--proto`, `--comment`, `--temp`).

#### 5.2 Importador de Migração CSF/LFD
- **Comando:**
  ```bash
  fwbull import-csf /etc/csf/csf.conf --allow /etc/csf/csf.allow --deny /etc/csf/csf.deny -o /etc/fwbull/fwbull.toml
  ```
- **Verificação:** Conversão fidedigna de portas abertas, limites de falha de login e listas de exclusão.

#### 5.3 REST Admin API & Socket IPC
- **Socket Unix:** Conexão em `/var/run/fwbull/fwbull.sock` responde a comandos JSON.
- **REST API HTTP:**
  ```bash
  curl -s -H "Authorization: Bearer <TOKEN>" http://127.0.0.1:8080/api/v1/status
  curl -s -H "Authorization: Bearer <TOKEN>" -X POST http://127.0.0.1:8080/api/v1/bans -d '{"ip":"198.51.100.99"}'
  ```

#### 5.4 Prometheus Metrics & Dashboards
- **Coleta de Métricas:**
  ```bash
  curl -s http://127.0.0.1:9100/metrics | grep fwbull_
  ```
- **Métricas Esperadas:**
  - `fwbull_active_bans{type="temporary"}`
  - `fwbull_active_bans{type="permanent"}`
  - `fwbull_packets_dropped_total`
  - `fwbull_lfd_matches_total{service="sshd"}`

#### 5.5 Notificações Multi-Canal
- **Verificação de Canais:** Disparar ban de teste e verificar chegada de notificação em Webhook/Discord/Slack/Telegram/Email com formatação adequada.

---

## 🔹 FASE 6: Empacotamento, Resiliência e Testes de Carga Extrema

### Objetivos
Certificação final do binário, empacotamento para distribuições Linux e testes de estresse em ambiente de alta carga.

### Itens de Verificação

#### 6.1 Instalação de Pacotes Nativos
- **Debian / Ubuntu:** `dpkg -i fwbull_<version>_amd64.deb`
- **RHEL / Rocky / Fedora:** `rpm -ivh fwbull-<version>.x86_64.rpm`
- **Arch Linux:** `pacman -U fwbull-<version>-x86_64.pkg.tar.zst`
- **Script Autônomo:** `curl -sSL https://get.fwbull.org/install.sh | bash`
- **Critério:** Arquivos instalados em `/usr/bin/fwbull`, `/etc/fwbull/`, man pages em `/usr/share/man/` e unit systemd registrada.

#### 6.2 Comportamento do Daemon Systemd
- **Comandos:**
  ```bash
  systemctl start fwbull
  systemctl status fwbull       # Verifica sinalização Type=notify
  systemctl reload fwbull       # Recarrega configurações sem zerar conexões
  systemctl restart fwbull      # Reinicia mantendo integridade
  systemctl stop fwbull         # Limpa regras e restaura estado
  ```

#### 6.3 Execução da Suite Automatizada (Docker Lab)
- **Comando:**
  ```bash
  ./tests/docker-lab/run_tests.sh
  ```
- **Critério de Sucesso:** Todos os 20 cenários executam e passam com código de saída 0.

#### 6.4 Teste de Carga e Concorrência (Stress & Leak Test)
- **Script Dedicado:**
  ```bash
  ./tests/docker-lab/stress_test.sh
  ```
- **Carga de Logs:** Injeção de 10.000 linhas de log em rajada (~10.000 logs/segundo).
- **Carga de Pacotes:** Envio de 20.000 pacotes TCP SYN em alta velocidade com `hping3`.
- **Carga de Mutações IPC/API:** 500 requisições concorrentes de ban com 20 threads simultâneas.
- **Carga de Inotify:** Criação concorrente de 1.000 arquivos suspeitos em `/tmp`.
- **Carga de Cluster Mesh:** 5.000 pacotes UDP assinados com HMAC em alta frequência.
- **Monitoramento de Recursos e Memory Leak:**
  - Medição de RSS Baseline vs Post-Stress.
  - Critério de Aceite: RAM RSS final < 60 MB, zero vazamento de memória e zero deadlocks.

---

## Matriz de Rastreabilidade e Sign-off

| Fase | Responsável | Status | Data de Aprovação | Observações |
| :--- | :--- | :--- | :--- | :--- |
| **Fase 1: Core Engine** | Eng. de Redes | [ ] Pendente | -- | Kernel `nftables` & Sets |
| **Fase 2: LFD & Detecção** | Eng. de Segurança | [ ] Pendente | -- | Log Parsers & DoS |
| **Fase 3: Auditoria do Host** | SecOps | [ ] Pendente | -- | Procfs & Inotify |
| **Fase 4: Threat Intel & Mesh**| Infra / SRE | [ ] Pendente | -- | Feeds, CF & Cluster |
| **Fase 5: CLI, API & Métricas**| DevOps / QA | [ ] Pendente | -- | REST, Socket & Grafana |
| **Fase 6: Pacotes & Carga** | Release Team | [ ] Pendente | -- | DEB/RPM & Stress Lab |
