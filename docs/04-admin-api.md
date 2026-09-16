# Admin REST API Reference

O ecossistema `fwbull` inclui o **`fwbull-api`**, um gateway HTTP REST API assíncrono e de alto desempenho projetado como um binário desacoplado do daemon principal. 

Ele permite consulta de telemetria, monitoramento de saúde do firewall, manipulação de bloqueios em tempo real e integração com painéis de controle de hospedagem (como cPanel, DirectAdmin, Cockpit, Plesk ou ferramentas de automação/Ansible) de forma segura através de **UNIX Domain Socket IPC** (`/run/fwbull/control.sock`).

---

## 1. Arquitetura e Modelo de Segurança

```
┌─────────────────────────────────────────────────────────────┐
│                 Painéis Web / Scripts / SOAR                │
└──────────────────────────────┬──────────────────────────────┘
                               │ HTTP REST (Bearer Token)
                               ▼
┌─────────────────────────────────────────────────────────────┐
│             fwbull-api (Serviço sem privilégios)            │
│                 (systemd: fwbull-api.service)               │
└──────────────────────────────┬──────────────────────────────┘
                               │ IPC / Unix Socket (/run/fwbull/control.sock)
                               ▼
┌─────────────────────────────────────────────────────────────┐
│             fwbull daemon (Motor Netfilter / Root)          │
│                  (systemd: fwbull.service)                  │
└─────────────────────────────────────────────────────────────┘
```

* **Princípio de Menor Privilégio:** O servidor HTTP `fwbull-api` roda isolado, sem necessidade de privilégios de kernel (`CAP_NET_ADMIN`), comunicando-se com o daemon via socket local.
* **Isolamento de Falhas:** Caso a interface HTTP sofra sobrecarga de conexões ou indisponibilidade, a filtragem de pacotes no kernel `nftables` e o LFD permanecem 100% operacionais.

---

## 2. Ativação e Configuração

No arquivo `/etc/fwbull/fwbull.toml`:

```toml
[api]
enabled = true
bind_addr = "127.0.0.1:8080"        # Endereço e porta HTTP (ex: 127.0.0.1:8080, 127.0.0.1:9090 ou 0.0.0.0:8088)
auth_token = "seu_token_secreto_aqui_12345"
allow_origins = ["*"]               # CORS para integração com interfaces web
```

> [!TIP]
> **Liberando a porta no firewall:** Se você configurar a API para ouvir em todas as interfaces (`0.0.0.0:PORTA`) em vez de apenas localhost, certifique-se de adicionar a porta escolhida em `[ports] tcp_in = [...]` no `fwbull.toml`.

---

## 3. Customização da Porta e Endereço de Bind

Caso a porta padrão `8080` já esteja em uso por outro serviço (como Tomcat, Jenkins ou proxy), você pode alterá-la facilmente por 4 métodos diferentes:

### 1. Via Arquivo de Configuração (`/etc/fwbull/fwbull.toml`)
```toml
[api]
bind_addr = "127.0.0.1:9090"
```

### 2. Via Variável de Ambiente / Arquivo do systemd (`/etc/default/fwbull-api`)
No arquivo `/etc/default/fwbull-api` (ou `/etc/sysconfig/fwbull-api`):
```bash
# Definir porta específica
FWBULL_API_PORT=9090

# Ou definir bind completo
FWBULL_API_BIND="127.0.0.1:9090"

# Ou passar opções adicionais
FWBULL_API_OPTS="--port 9090"
```

### 3. Via Parâmetros de Linha de Comando (`fwbull-api`)
```bash
# Alterar apenas a porta
fwbull-api --port 9090

# Alterar endereço de bind completo
fwbull-api --bind 0.0.0.0:8888 --token "meu_token_secreto"
```

---

## 4. Gestão do Serviço (`systemd` e CLI)

### Gerenciamento via systemd

```bash
# Iniciar o gateway da API
sudo systemctl enable --now fwbull-api

# Verificar status do serviço
sudo systemctl status fwbull-api

# Reiniciar API
sudo systemctl restart fwbull-api
```

### Execução Direta via CLI (`fwbull-api`)

O binário `fwbull-api` aceita argumentos customizados para testes ou ambientes especiais:

```bash
# Iniciar com arquivo de configuração padrão
fwbull-api

# Iniciar com bind e token customizados
fwbull-api --port 9090 --token "meu_token_123" --socket /run/fwbull/control.sock
```

---

## 4. Autenticação

Quando `auth_token` estiver configurado, todas as requisições devem incluir o cabeçalho:

```http
Authorization: Bearer seu_token_secreto_aqui_12345
```

Requisições sem o token ou com token inválido recebem `HTTP 401 Unauthorized`.

---

## 5. Endpoints REST (`/api/v1/*`)

### 5.1 `GET /api/v1/status`
Retorna métricas em tempo real sobre a saúde do daemon, tempo de atividade e regras do kernel.

**Exemplo de Resposta (HTTP 200 OK):**
```json
{
  "version": "0.1.0",
  "uptime_seconds": 86400,
  "rules_count": 45,
  "threat_feed_ips_count": 12450,
  "total_bans_count": 8
}
```

---

### 5.2 `GET /api/v1/bans`
Retorna a lista completa de endereços IP temporariamente ou permanentemente banidos.

**Exemplo de Resposta (HTTP 200 OK):**
```json
[
  {
    "ip": "198.51.100.25",
    "permanent": false,
    "duration_secs": 3600,
    "reason": "SSH brute-force (3 failures)"
  },
  {
    "ip": "203.0.113.88",
    "permanent": true,
    "reason": "Permanent ban escalation"
  }
]
```

---

### 5.3 `POST /api/v1/bans`
Aplica um banimento manual a um IP específico. O comando é transmitido via IPC ao daemon, adicionado aos sets do `nftables` e propagado para o `EventBus`.

**Corpo da Requisição (JSON):**
```json
{
  "ip": "198.51.100.55",
  "permanent": false,
  "duration_secs": 7200,
  "reason": "Manual ban via cPanel interface"
}
```

**Exemplo de Resposta (HTTP 201 Created):**
```json
{
  "ip": "198.51.100.55",
  "permanent": false,
  "duration_secs": 7200,
  "reason": "Manual ban via cPanel interface"
}
```

---

### 5.4 `DELETE /api/v1/bans/{ip}`
Desbloqueia um IP imediatamente, removendo-o dos sets do kernel `nftables`.

**Exemplo de Requisição:**
```bash
curl -X DELETE -H "Authorization: Bearer seu_token" \
  http://127.0.0.1:8080/api/v1/bans/198.51.100.55
```

**Exemplo de Resposta (HTTP 200 OK):**
```json
{
  "status": "unbanned",
  "ip": "198.51.100.55"
}
```

---

### 5.5 `POST /api/v1/reload`
Solicita a recarga das configurações e a recompilação atômica do conjunto de regras do firewall.

**Exemplo de Resposta (HTTP 200 OK):**
```json
{
  "status": "reloaded"
}
```

---

## 6. Testando no Laboratório Docker Compose

O ambiente Docker de testes possui a porta `8080` mapeada e um script automatizado de verificação de ponta a ponta:

```bash
# 1. Compilar os binários de release
cargo build --release

# 2. Subir o laboratório Docker
cd tests/docker-lab
docker compose up -d --build

# 3. Executar os testes automatizados da API
bash test_api.sh
```
