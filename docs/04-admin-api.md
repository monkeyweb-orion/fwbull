# Admin REST API Reference

O `fwbull` inclui um servidor HTTP REST API assíncrono e de alto desempenho para consulta de telemetria, monitoramento de saúde do firewall, manipulação de bloqueios em tempo real e integração com painéis de controle de hospedagem (como cPanel, DirectAdmin, Cockpit, Plesk ou ferramentas de automação/Ansible).

---

## 1. Ativação e Configuração

No arquivo `/etc/fwbull/fwbull.toml`:

```toml
[api]
enabled = true
bind_addr = "127.0.0.1:8080"
auth_token = "seu_token_secreto_aqui_12345"
allow_origins = ["*"]
```

---

## 2. Autenticação

Quando `auth_token` estiver configurado, todas as requisições devem incluir o cabeçalho:

```http
Authorization: Bearer seu_token_secreto_aqui_12345
```

Requisições sem o token ou com token inválido recebem `HTTP 401 Unauthorized`.

---

## 3. Endpoints

### 3.1 `GET /api/v1/status`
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

### 3.2 `GET /api/v1/bans`
Retorna a lista completa de endereços IP temporariamente ou permanentemente banidos.

**Exemplo de Resposta (HTTP 200 OK):**
```json
[
  {
    "ip": "198.51.100.25",
    "permanent": false,
    "duration_secs": 3600,
    "reason": "SSH brute-force (3 failures)",
    "banned_at": 1726200000
  },
  {
    "ip": "203.0.113.88",
    "permanent": true,
    "reason": "Permanent ban escalation (exceeded 3 temp bans)",
    "banned_at": 1726195000
  }
]
```

---

### 3.3 `POST /api/v1/bans`
Aplica um banimento manual a um IP específico. O evento é propagado instantaneamente para os sets do `nftables`, notificado via webhooks e sincronizado com a borda da Cloudflare (caso ativado).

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
  "reason": "Manual ban via cPanel interface",
  "banned_at": 1726200100
}
```

---

### 3.4 `DELETE /api/v1/bans/{ip}`
Desbloqueia um IP imediatamente, removendo-o dos sets do kernel `nftables` e cancelando o bloqueio na borda Cloudflare.

**Exemplo de Requisição:**
```bash
curl -X DELETE -H "Authorization: Bearer seu_token" http://127.0.0.1:8080/api/v1/bans/198.51.100.55
```

**Exemplo de Resposta (HTTP 200 OK):**
```json
{
  "status": "unbanned",
  "ip": "198.51.100.55"
}
```

---

### 3.5 `POST /api/v1/reload`
Solicita a recarga das configurações e do conjunto de regras do firewall.

**Exemplo de Resposta (HTTP 200 OK):**
```json
{
  "status": "reloaded"
}
```
